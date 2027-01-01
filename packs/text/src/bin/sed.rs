use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;

use regex::{Regex, RegexBuilder};

#[derive(Clone)]
enum Addr {
    Line(usize),
    Last,
    Regex(Regex),
}

#[derive(Clone)]
enum AddrSpec {
    All,
    One(Addr),
    Range(Addr, Addr),
}

#[derive(Clone)]
struct Rule {
    addr: AddrSpec,
    negate: bool,
    cmd: Cmd,
    in_range: bool,
}

#[derive(Clone)]
enum Cmd {
    Sub {
        re: Regex,
        rep: String,
        global: bool,
        print: bool,
        nth: Option<usize>,
    },
    Delete,
    Print,
    Quit,
    LineNum,
    Translit {
        from: Vec<char>,
        to: Vec<char>,
    },
    Append(String),
    Insert(String),
    Change(String),
}

fn bre_to_ere(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0;
    let mut in_bracket = false;
    while i < chars.len() {
        let c = chars[i];
        if in_bracket {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if c == ']' {
                in_bracket = false;
            }
            i += 1;
            continue;
        }
        if c == '[' {
            in_bracket = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            match next {
                '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                    out.push(next);
                    i += 2;
                    continue;
                }
                _ => {
                    out.push('\\');
                    out.push(next);
                    i += 2;
                    continue;
                }
            }
        }
        match c {
            '(' | ')' | '{' | '}' | '+' | '?' | '|' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

fn compile_pat(pat: &str, extended: bool, ignore_case: bool) -> Result<Regex, String> {
    let ere = if extended { pat.to_owned() } else { bre_to_ere(pat) };
    RegexBuilder::new(&ere)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|e| format!("invalid regex '{pat}': {e}"))
}

fn parse_delimited(chars: &[char], mut idx: usize, delim: char) -> Result<(String, usize), String> {
    let mut out = String::new();
    while idx < chars.len() {
        let c = chars[idx];
        if c == '\\' && idx + 1 < chars.len() {
            let next = chars[idx + 1];
            if next == delim {
                out.push(delim);
                idx += 2;
                continue;
            }
            out.push('\\');
            out.push(next);
            idx += 2;
            continue;
        }
        if c == delim {
            return Ok((out, idx + 1));
        }
        out.push(c);
        idx += 1;
    }
    Err(format!("unterminated delimiter '{delim}'"))
}

fn parse_addr(chars: &[char], mut idx: usize, extended: bool) -> Result<Option<(Addr, usize)>, String> {
    while idx < chars.len() && chars[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= chars.len() {
        return Ok(None);
    }
    if chars[idx] == '$' {
        return Ok(Some((Addr::Last, idx + 1)));
    }
    if chars[idx].is_ascii_digit() {
        let start = idx;
        while idx < chars.len() && chars[idx].is_ascii_digit() {
            idx += 1;
        }
        let s: String = chars[start..idx].iter().collect();
        let n = s.parse::<usize>().map_err(|e| format!("bad line number: {e}"))?;
        return Ok(Some((Addr::Line(n), idx)));
    }
    if chars[idx] == '/' || (chars[idx] == '\\' && idx + 1 < chars.len()) {
        let delim = if chars[idx] == '\\' {
            idx += 1;
            chars[idx]
        } else {
            '/'
        };
        let (pat, next) = parse_delimited(chars, idx + 1, delim)?;
        let re = compile_pat(&pat, extended, false)?;
        return Ok(Some((Addr::Regex(re), next)));
    }
    Ok(None)
}

fn parse_script(script: &str, extended: bool) -> Result<Vec<Rule>, String> {
    let chars: Vec<char> = script.chars().collect();
    let mut idx = 0;
    let mut rules = Vec::new();

    while idx < chars.len() {
        while idx < chars.len() && (chars[idx].is_ascii_whitespace() || chars[idx] == ';') {
            idx += 1;
        }
        if idx >= chars.len() {
            break;
        }
        if chars[idx] == '#' {
            while idx < chars.len() && chars[idx] != '\n' {
                idx += 1;
            }
            continue;
        }

        let addr = if let Some((a1, next1)) = parse_addr(&chars, idx, extended)? {
            idx = next1;
            while idx < chars.len() && (chars[idx] == ' ' || chars[idx] == '\t') {
                idx += 1;
            }
            if idx < chars.len() && chars[idx] == ',' {
                idx += 1;
                let Some((a2, next2)) = parse_addr(&chars, idx, extended)? else {
                    return Err("expected second address after ','".to_owned());
                };
                idx = next2;
                AddrSpec::Range(a1, a2)
            } else {
                AddrSpec::One(a1)
            }
        } else {
            AddrSpec::All
        };

        while idx < chars.len() && (chars[idx] == ' ' || chars[idx] == '\t') {
            idx += 1;
        }
        let mut negate = false;
        if idx < chars.len() && chars[idx] == '!' {
            negate = true;
            idx += 1;
            while idx < chars.len() && (chars[idx] == ' ' || chars[idx] == '\t') {
                idx += 1;
            }
        }

        if idx >= chars.len() {
            return Err("missing command".to_owned());
        }

        let cmd_ch = chars[idx];
        idx += 1;
        let cmd = match cmd_ch {
            'd' => Cmd::Delete,
            'p' => Cmd::Print,
            'q' => Cmd::Quit,
            '=' => Cmd::LineNum,
            's' => {
                let Some(&delim) = chars.get(idx) else {
                    return Err("unterminated 's' command".to_owned());
                };
                let (pat, next1) = parse_delimited(&chars, idx + 1, delim)?;
                let (rep, next2) = parse_delimited(&chars, next1, delim)?;
                idx = next2;
                let mut global = false;
                let mut print = false;
                let mut icase = false;
                let mut nth = None;
                while idx < chars.len()
                    && !chars[idx].is_ascii_whitespace()
                    && chars[idx] != ';'
                    && chars[idx] != '}'
                {
                    match chars[idx] {
                        'g' => global = true,
                        'p' => print = true,
                        'i' | 'I' => icase = true,
                        c if c.is_ascii_digit() => {
                            nth = Some(c.to_digit(10).unwrap_or(1) as usize);
                        }
                        other => return Err(format!("unknown flag '{other}' in s command")),
                    }
                    idx += 1;
                }
                let re = compile_pat(&pat, extended, icase)?;
                Cmd::Sub {
                    re,
                    rep,
                    global,
                    print,
                    nth,
                }
            }
            'y' => {
                let Some(&delim) = chars.get(idx) else {
                    return Err("unterminated 'y' command".to_owned());
                };
                let (from_s, next1) = parse_delimited(&chars, idx + 1, delim)?;
                let (to_s, next2) = parse_delimited(&chars, next1, delim)?;
                idx = next2;
                let from: Vec<char> = from_s.chars().collect();
                let to: Vec<char> = to_s.chars().collect();
                if from.len() != to.len() {
                    return Err("strings for 'y' command are different lengths".to_owned());
                }
                Cmd::Translit { from, to }
            }
            'a' | 'i' | 'c' => {
                if idx < chars.len() && chars[idx] == '\\' {
                    idx += 1;
                    if idx < chars.len() && chars[idx] == '\n' {
                        idx += 1;
                    }
                } else {
                    while idx < chars.len() && (chars[idx] == ' ' || chars[idx] == '\t') {
                        idx += 1;
                    }
                }
                let start = idx;
                while idx < chars.len() && chars[idx] != '\n' {
                    idx += 1;
                }
                let text: String = chars[start..idx].iter().collect();
                match cmd_ch {
                    'a' => Cmd::Append(text),
                    'i' => Cmd::Insert(text),
                    _ => Cmd::Change(text),
                }
            }
            other => return Err(format!("unknown command '{other}'")),
        };

        rules.push(Rule {
            addr,
            negate,
            cmd,
            in_range: false,
        });
    }

    Ok(rules)
}

fn addr_matches(addr: &Addr, line_no: usize, is_last: bool, line: &str) -> bool {
    match addr {
        Addr::Line(n) => line_no == *n,
        Addr::Last => is_last,
        Addr::Regex(re) => re.is_match(line),
    }
}

fn rule_matches(rule: &mut Rule, line_no: usize, is_last: bool, line: &str) -> bool {
    let raw = match &rule.addr {
        AddrSpec::All => true,
        AddrSpec::One(a) => addr_matches(a, line_no, is_last, line),
        AddrSpec::Range(start, end) => {
            if rule.in_range {
                if addr_matches(end, line_no, is_last, line) {
                    rule.in_range = false;
                }
                true
            } else if addr_matches(start, line_no, is_last, line) {
                if !matches!(end, Addr::Line(n) if *n <= line_no) {
                    rule.in_range = true;
                }
                true
            } else {
                false
            }
        }
    };
    raw ^ rule.negate
}

fn expand_replacement(rep: &str, caps: &regex::Captures<'_>) -> String {
    let mut out = String::with_capacity(rep.len());
    let chars: Vec<char> = rep.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '&' {
            if let Some(m) = caps.get(0) {
                out.push_str(m.as_str());
            }
            i += 1;
        } else if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            match next {
                '1'..='9' => {
                    let g = (next as usize) - ('0' as usize);
                    if let Some(m) = caps.get(g) {
                        out.push_str(m.as_str());
                    }
                    i += 2;
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                }
                '&' | '\\' => {
                    out.push(next);
                    i += 2;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn apply_sub(
    line: &str,
    re: &Regex,
    rep: &str,
    global: bool,
    nth: Option<usize>,
) -> (String, bool) {
    if global {
        let mut matched = false;
        let out = re
            .replace_all(line, |caps: &regex::Captures<'_>| {
                matched = true;
                expand_replacement(rep, caps)
            })
            .into_owned();
        (out, matched)
    } else if let Some(target_n) = nth.filter(|&n| n > 1) {
        let mut count = 0usize;
        let mut matched = false;
        let out = re
            .replace_all(line, |caps: &regex::Captures<'_>| {
                count += 1;
                if count == target_n {
                    matched = true;
                    expand_replacement(rep, caps)
                } else {
                    caps.get(0).map_or("", |m| m.as_str()).to_owned()
                }
            })
            .into_owned();
        (out, matched)
    } else {
        let mut matched = false;
        let out = re
            .replace(line, |caps: &regex::Captures<'_>| {
                matched = true;
                expand_replacement(rep, caps)
            })
            .into_owned();
        (out, matched)
    }
}

fn process_lines<R: BufRead, W: Write>(
    mut reader: R,
    rules: &mut [Rule],
    quiet: bool,
    out: &mut W,
) -> io::Result<()> {
    for r in rules.iter_mut() {
        r.in_range = false;
    }

    let mut lines: Vec<(String, bool)> = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let has_nl = buf.ends_with(b"\n");
        let slice = if has_nl { &buf[..buf.len() - 1] } else { &buf[..] };
        lines.push((String::from_utf8_lossy(slice).into_owned(), has_nl));
    }

    let total = lines.len();
    for (idx, (mut pattern, has_nl)) in lines.into_iter().enumerate() {
        let line_no = idx + 1;
        let is_last = line_no == total;
        let mut deleted = false;
        let mut quit = false;
        let mut appends: Vec<String> = Vec::new();

        for rule in rules.iter_mut() {
            if !rule_matches(rule, line_no, is_last, &pattern) {
                continue;
            }
            match &rule.cmd {
                Cmd::Delete => {
                    deleted = true;
                    break;
                }
                Cmd::Print => {
                    writeln!(out, "{pattern}")?;
                }
                Cmd::Quit => {
                    quit = true;
                    break;
                }
                Cmd::LineNum => {
                    writeln!(out, "{line_no}")?;
                }
                Cmd::Sub {
                    re,
                    rep,
                    global,
                    print,
                    nth,
                } => {
                    let (new_pat, did_match) = apply_sub(&pattern, re, rep, *global, *nth);
                    pattern = new_pat;
                    if did_match && *print {
                        writeln!(out, "{pattern}")?;
                    }
                }
                Cmd::Translit { from, to } => {
                    let mapped: String = pattern
                        .chars()
                        .map(|c| {
                            from.iter()
                                .position(|&f| f == c)
                                .map_or(c, |p| to[p])
                        })
                        .collect();
                    pattern = mapped;
                }
                Cmd::Insert(txt) => {
                    writeln!(out, "{txt}")?;
                }
                Cmd::Append(txt) => {
                    appends.push(txt.clone());
                }
                Cmd::Change(txt) => {
                    writeln!(out, "{txt}")?;
                    deleted = true;
                    break;
                }
            }
        }

        if !deleted && !quiet {
            if has_nl {
                writeln!(out, "{pattern}")?;
            } else {
                write!(out, "{pattern}")?;
            }
        }
        for a in appends {
            writeln!(out, "{a}")?;
        }
        if quit {
            break;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut quiet = false;
    let mut extended = false;
    let mut in_place: Option<Option<String>> = None;
    let mut scripts: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && arg == "--help" {
            println!("Usage: sed [-n] [-E|-r] [-i[SUFFIX]] [-e SCRIPT] [-f FILE] [SCRIPT] [FILE...]");
            return ExitCode::SUCCESS;
        }
        if !after_dashdash && arg == "--version" {
            println!("sed (potemkin-text) 0.1.0");
            return ExitCode::SUCCESS;
        }
        if !after_dashdash && arg.starts_with("--") {
            if let Some(v) = arg.strip_prefix("--expression=") {
                scripts.push(v.to_owned());
            } else if let Some(v) = arg.strip_prefix("--file=") {
                match fs::read_to_string(v) {
                    Ok(s) => scripts.push(s),
                    Err(e) => {
                        eprintln!("sed: {v}: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else if let Some(v) = arg.strip_prefix("--in-place=") {
                in_place = Some(Some(v.to_owned()));
            } else {
                match arg.as_str() {
                    "--quiet" | "--silent" => quiet = true,
                    "--regexp-extended" => extended = true,
                    "--in-place" => in_place = Some(None),
                    other => {
                        eprintln!("sed: unrecognized option '{other}'");
                        return ExitCode::from(1);
                    }
                }
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut idx = 0;
            while idx < chars.len() {
                match chars[idx] {
                    'n' => quiet = true,
                    'E' | 'r' => extended = true,
                    'i' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        in_place = Some((!rest.is_empty()).then_some(rest));
                        break;
                    }
                    'e' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        if !rest.is_empty() {
                            scripts.push(rest);
                        } else {
                            i += 1;
                            let Some(v) = args.get(i) else {
                                eprintln!("sed: option '-e' requires an argument");
                                return ExitCode::from(1);
                            };
                            scripts.push(v.clone());
                        }
                        break;
                    }
                    'f' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        let path = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            let Some(v) = args.get(i) else {
                                eprintln!("sed: option '-f' requires an argument");
                                return ExitCode::from(1);
                            };
                            v.clone()
                        };
                        match fs::read_to_string(&path) {
                            Ok(s) => scripts.push(s),
                            Err(e) => {
                                eprintln!("sed: {path}: {e}");
                                return ExitCode::from(1);
                            }
                        }
                        break;
                    }
                    other => {
                        eprintln!("sed: invalid option -- '{other}'");
                        return ExitCode::from(1);
                    }
                }
                idx += 1;
            }
            i += 1;
            continue;
        }

        if scripts.is_empty() {
            scripts.push(arg.clone());
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    if scripts.is_empty() {
        eprintln!("sed: no script provided");
        return ExitCode::from(1);
    }

    let combined_script = scripts.join("\n");
    let mut rules = match parse_script(&combined_script, extended) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sed: {e}");
            return ExitCode::from(1);
        }
    };

    if files.is_empty() {
        let stdin = io::stdin();
        let mut out = BufWriter::new(io::stdout());
        if let Err(e) = process_lines(stdin.lock(), &mut rules, quiet, &mut out) {
            eprintln!("sed: {e}");
            return ExitCode::from(1);
        }
        let _ = out.flush();
        return ExitCode::SUCCESS;
    }

    if let Some(backup_ext) = in_place {
        for f in &files {
            let content = match fs::read(f) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("sed: {f}: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Some(ext) = &backup_ext {
                let bak = format!("{f}{ext}");
                if let Err(e) = fs::write(&bak, &content) {
                    eprintln!("sed: {bak}: {e}");
                    return ExitCode::from(1);
                }
            }
            let mut rendered = Vec::new();
            if let Err(e) = process_lines(io::Cursor::new(&content), &mut rules, quiet, &mut rendered) {
                eprintln!("sed: {f}: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = fs::write(f, &rendered) {
                eprintln!("sed: {f}: {e}");
                return ExitCode::from(1);
            }
        }
        return ExitCode::SUCCESS;
    }

    let mut out = BufWriter::new(io::stdout());
    for f in &files {
        let res = if f == "-" {
            process_lines(io::stdin().lock(), &mut rules, quiet, &mut out)
        } else {
            match fs::File::open(f) {
                Ok(file) => process_lines(BufReader::new(file), &mut rules, quiet, &mut out),
                Err(e) => {
                    eprintln!("sed: {f}: {e}");
                    return ExitCode::from(1);
                }
            }
        };
        if let Err(e) = res {
            eprintln!("sed: {f}: {e}");
            return ExitCode::from(1);
        }
    }
    let _ = out.flush();
    ExitCode::SUCCESS
}
