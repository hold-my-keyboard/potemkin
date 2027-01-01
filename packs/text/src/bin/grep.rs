use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use regex::{Regex, RegexBuilder};
use walkdir::WalkDir;

#[derive(Default)]
struct Opts {
    ignore_case: bool,
    invert: bool,
    line_number: bool,
    count_only: bool,
    extended: bool,
    fixed: bool,
    recursive: bool,
    files_with_matches: bool,
    files_without_match: bool,
    quiet: bool,
    only_matching: bool,
    force_filename: Option<bool>,
    word_regexp: bool,
    line_regexp: bool,
    no_messages: bool,
    max_count: Option<usize>,
    patterns: Vec<String>,
    files: Vec<String>,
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

fn build_regex(opts: &Opts) -> Result<Regex, String> {
    let mut parts = Vec::with_capacity(opts.patterns.len());
    for raw in &opts.patterns {
        let body = if opts.fixed {
            regex::escape(raw)
        } else if opts.extended {
            raw.clone()
        } else {
            bre_to_ere(raw)
        };
        let wrapped = if opts.line_regexp {
            format!("^(?:{body})$")
        } else if opts.word_regexp {
            format!(r"\b(?:{body})\b")
        } else {
            body
        };
        parts.push(wrapped);
    }
    let combined = if parts.len() == 1 {
        parts.remove(0)
    } else {
        parts
            .into_iter()
            .map(|p| format!("(?:{p})"))
            .collect::<Vec<_>>()
            .join("|")
    };
    RegexBuilder::new(&combined)
        .case_insensitive(opts.ignore_case)
        .build()
        .map_err(|e| format!("invalid pattern: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut opts = Opts::default();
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
            println!("Usage: grep [OPTION]... PATTERNS [FILE]...");
            return ExitCode::SUCCESS;
        }
        if !after_dashdash && arg == "--version" {
            println!("grep (potemkin-text) 0.1.0");
            return ExitCode::SUCCESS;
        }
        if !after_dashdash && arg.starts_with("--") {
            if let Some(v) = arg.strip_prefix("--regexp=") {
                opts.patterns.push(v.to_owned());
            } else if let Some(v) = arg.strip_prefix("--file=") {
                if let Err(e) = load_pattern_file(v, &mut opts.patterns) {
                    eprintln!("grep: {v}: {e}");
                    return ExitCode::from(2);
                }
            } else if let Some(v) = arg.strip_prefix("--max-count=") {
                let Ok(n) = v.parse::<usize>() else {
                    eprintln!("grep: invalid max count '{v}'");
                    return ExitCode::from(2);
                };
                opts.max_count = Some(n);
            } else {
                match arg.as_str() {
                    "--ignore-case" => opts.ignore_case = true,
                    "--invert-match" => opts.invert = true,
                    "--line-number" => opts.line_number = true,
                    "--count" => opts.count_only = true,
                    "--extended-regexp" => opts.extended = true,
                    "--fixed-strings" => opts.fixed = true,
                    "--recursive" => opts.recursive = true,
                    "--files-with-matches" => opts.files_with_matches = true,
                    "--files-without-match" => opts.files_without_match = true,
                    "--quiet" | "--silent" => opts.quiet = true,
                    "--only-matching" => opts.only_matching = true,
                    "--with-filename" => opts.force_filename = Some(true),
                    "--no-filename" => opts.force_filename = Some(false),
                    "--word-regexp" => opts.word_regexp = true,
                    "--line-regexp" => opts.line_regexp = true,
                    "--no-messages" => opts.no_messages = true,
                    other => {
                        eprintln!("grep: unrecognized option '{other}'");
                        return ExitCode::from(2);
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
                    'i' => opts.ignore_case = true,
                    'v' => opts.invert = true,
                    'n' => opts.line_number = true,
                    'c' => opts.count_only = true,
                    'E' => opts.extended = true,
                    'F' => opts.fixed = true,
                    'r' | 'R' => opts.recursive = true,
                    'l' => opts.files_with_matches = true,
                    'L' => opts.files_without_match = true,
                    'q' => opts.quiet = true,
                    'o' => opts.only_matching = true,
                    'H' => opts.force_filename = Some(true),
                    'h' => opts.force_filename = Some(false),
                    'w' => opts.word_regexp = true,
                    'x' => opts.line_regexp = true,
                    's' => opts.no_messages = true,
                    'e' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        if !rest.is_empty() {
                            opts.patterns.push(rest);
                        } else {
                            i += 1;
                            let Some(v) = args.get(i) else {
                                eprintln!("grep: option requires an argument -- 'e'");
                                return ExitCode::from(2);
                            };
                            opts.patterns.push(v.clone());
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
                                eprintln!("grep: option requires an argument -- 'f'");
                                return ExitCode::from(2);
                            };
                            v.clone()
                        };
                        if let Err(e) = load_pattern_file(&path, &mut opts.patterns) {
                            eprintln!("grep: {path}: {e}");
                            return ExitCode::from(2);
                        }
                        break;
                    }
                    'm' => {
                        let rest: String = chars[idx + 1..].iter().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            let Some(v) = args.get(i) else {
                                eprintln!("grep: option requires an argument -- 'm'");
                                return ExitCode::from(2);
                            };
                            v.clone()
                        };
                        let Ok(n) = val.parse::<usize>() else {
                            eprintln!("grep: invalid max count '{val}'");
                            return ExitCode::from(2);
                        };
                        opts.max_count = Some(n);
                        break;
                    }
                    other => {
                        eprintln!("grep: invalid option -- '{other}'");
                        return ExitCode::from(2);
                    }
                }
                idx += 1;
            }
            i += 1;
            continue;
        }

        if opts.patterns.is_empty() {
            opts.patterns.push(arg.clone());
        } else {
            opts.files.push(arg.clone());
        }
        i += 1;
    }

    if opts.patterns.is_empty() {
        eprintln!("Usage: grep [OPTION]... PATTERNS [FILE]...");
        return ExitCode::from(2);
    }

    let re = match build_regex(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("grep: {e}");
            return ExitCode::from(2);
        }
    };

    let mut targets: Vec<String> = Vec::new();
    let mut had_error = false;

    if opts.files.is_empty() {
        if opts.recursive {
            collect_recursive(".", &mut targets, &mut had_error, opts.no_messages);
        } else {
            targets.push("-".to_owned());
        }
    } else {
        for f in &opts.files {
            if f == "-" {
                targets.push("-".to_owned());
            } else if Path::new(f).is_dir() {
                if opts.recursive {
                    collect_recursive(f, &mut targets, &mut had_error, opts.no_messages);
                } else if !opts.no_messages {
                    eprintln!("grep: {f}: Is a directory");
                    had_error = true;
                }
            } else {
                targets.push(f.clone());
            }
        }
    }

    let show_filename = opts
        .force_filename
        .unwrap_or_else(|| targets.len() > 1 || opts.recursive);

    let mut any_match = false;
    let mut out = BufWriter::new(io::stdout());

    for target in &targets {
        let label = if target == "-" { "(standard input)" } else { target.as_str() };
        let res = if target == "-" {
            let stdin = io::stdin();
            search_reader(stdin.lock(), label, show_filename, &opts, &re, &mut out)
        } else {
            match File::open(target) {
                Ok(f) => search_reader(BufReader::new(f), label, show_filename, &opts, &re, &mut out),
                Err(e) => {
                    if !opts.no_messages {
                        eprintln!("grep: {target}: {e}");
                    }
                    had_error = true;
                    continue;
                }
            }
        };

        match res {
            Ok(matched) => {
                if matched {
                    any_match = true;
                    if opts.quiet {
                        let _ = out.flush();
                        return ExitCode::SUCCESS;
                    }
                }
            }
            Err(e) => {
                if !opts.no_messages {
                    eprintln!("grep: {label}: {e}");
                }
                had_error = true;
            }
        }
    }

    let _ = out.flush();
    if had_error && !any_match {
        ExitCode::from(2)
    } else if any_match {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn load_pattern_file(path: &str, patterns: &mut Vec<String>) -> io::Result<()> {
    let text = fs::read_to_string(path)?;
    for line in text.lines() {
        patterns.push(line.to_owned());
    }
    Ok(())
}

fn collect_recursive(
    root: &str,
    targets: &mut Vec<String>,
    had_error: &mut bool,
    no_messages: bool,
) {
    let mut entries = Vec::new();
    for entry in WalkDir::new(root) {
        match entry {
            Ok(e) => {
                if e.file_type().is_file() {
                    entries.push(e.path().to_string_lossy().into_owned());
                }
            }
            Err(e) => {
                if !no_messages {
                    eprintln!("grep: {e}");
                }
                *had_error = true;
            }
        }
    }
    entries.sort();
    targets.extend(entries);
}

fn search_reader<R: BufRead, W: Write>(
    mut reader: R,
    label: &str,
    show_filename: bool,
    opts: &Opts,
    re: &Regex,
    out: &mut W,
) -> io::Result<bool> {
    let mut count = 0usize;
    let mut line_no = 0usize;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        line_no += 1;
        let line_bytes = if buf.ends_with(b"\n") {
            &buf[..buf.len() - 1]
        } else {
            &buf[..]
        };
        let line_bytes = if line_bytes.ends_with(b"\r") {
            &line_bytes[..line_bytes.len() - 1]
        } else {
            line_bytes
        };
        let line = String::from_utf8_lossy(line_bytes);
        let is_match = re.is_match(&line) ^ opts.invert;

        if is_match {
            count += 1;
            if opts.quiet {
                return Ok(true);
            }
            if opts.files_with_matches {
                writeln!(out, "{label}")?;
                return Ok(true);
            }
            if !opts.count_only && !opts.files_without_match {
                if opts.only_matching && !opts.invert {
                    for m in re.find_iter(&line) {
                        if show_filename {
                            write!(out, "{label}:")?;
                        }
                        if opts.line_number {
                            write!(out, "{line_no}:")?;
                        }
                        writeln!(out, "{}", m.as_str())?;
                    }
                } else {
                    if show_filename {
                        write!(out, "{label}:")?;
                    }
                    if opts.line_number {
                        write!(out, "{line_no}:")?;
                    }
                    writeln!(out, "{line}")?;
                }
            }
            if let Some(max) = opts.max_count
                && count >= max
            {
                break;
            }
        }
    }

    if opts.files_without_match {
        if count == 0 {
            writeln!(out, "{label}")?;
        }
    } else if opts.count_only {
        if show_filename {
            writeln!(out, "{label}:{count}")?;
        } else {
            writeln!(out, "{count}")?;
        }
    }

    Ok(count > 0)
}
