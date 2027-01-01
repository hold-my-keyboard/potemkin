//! Compact POSIX-style shell evaluator for the browser (`potemkin-web`) runtime.
//!
//! Executes core builtins and audio commands directly against `VirtualRoot` and
//! `CaptureAudioBackend`, and returns a [`DelegatedCall`] for external WASI commands
//! (`python3`, `jq`, `awk`, `sed`, etc.) so `web/wasi-p1.js` can run them in the browser.

use std::collections::BTreeSet;
use std::time::Duration;

use potemkin_audio::{
    AudioBackend, AudioError, AudioStreamSpec, decode_wav, encode_wav, generate_sine_wave,
};
use potemkin_vfs::{FileType, OpenFlags, VfsPath};

use crate::{DelegatedCall, ExecResultJson, PotemkinWeb, file_type_label};

struct CmdOut {
    code: i32,
    stdout: String,
    stderr: String,
    delegated: Option<DelegatedCall>,
}

impl CmdOut {
    fn ok(stdout: impl Into<String>) -> Self {
        Self {
            code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
            delegated: None,
        }
    }

    fn err(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            code,
            stdout: String::new(),
            stderr: stderr.into(),
            delegated: None,
        }
    }
}

pub(crate) fn eval_script(state: &mut PotemkinWeb, script: &str) -> ExecResultJson {
    let mut all_out = String::new();
    let mut all_err = String::new();
    let mut last_code = 0i32;

    for raw_line in script.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let segments = split_list(line);
        for (op, seg) in segments {
            let run_next = if op == "&&" && last_code != 0 {
                false
            } else {
                !(op == "||" && last_code == 0)
            };
            if !run_next {
                continue;
            }
            let out = eval_pipeline(state, &seg);
            all_out.push_str(&out.stdout);
            all_err.push_str(&out.stderr);
            last_code = out.code;
            state.last_status = last_code;
            if let Some(delegated) = out.delegated {
                return ExecResultJson {
                    exit_code: last_code,
                    stdout: all_out,
                    stderr: all_err,
                    cwd: state.cwd.as_str().to_owned(),
                    delegated: Some(delegated),
                };
            }
        }
    }

    ExecResultJson {
        exit_code: last_code,
        stdout: all_out,
        stderr: all_err,
        cwd: state.cwd.as_str().to_owned(),
        delegated: None,
    }
}

fn split_list(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut op = String::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut escaped = false;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            cur.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && !in_sq {
            cur.push(ch);
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            cur.push(ch);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq {
            if ch == ';' {
                let s = cur.trim().to_owned();
                if !s.is_empty() {
                    out.push((op, s));
                }
                cur.clear();
                op = ";".to_owned();
                i += 1;
                continue;
            }
            if ch == '&' && chars.get(i + 1) == Some(&'&') {
                let s = cur.trim().to_owned();
                if !s.is_empty() {
                    out.push((op, s));
                }
                cur.clear();
                op = "&&".to_owned();
                i += 2;
                continue;
            }
            if ch == '|' && chars.get(i + 1) == Some(&'|') {
                let s = cur.trim().to_owned();
                if !s.is_empty() {
                    out.push((op, s));
                }
                cur.clear();
                op = "||".to_owned();
                i += 2;
                continue;
            }
        }
        cur.push(ch);
        i += 1;
    }
    let s = cur.trim().to_owned();
    if !s.is_empty() {
        out.push((op, s));
    }
    out
}

fn split_pipes(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_sq {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            cur.push(ch);
            continue;
        }
        if ch == '|' && !in_sq && !in_dq {
            let s = cur.trim().to_owned();
            if !s.is_empty() {
                out.push(s);
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    let s = cur.trim().to_owned();
    if !s.is_empty() {
        out.push(s);
    }
    out
}

fn tokenize_and_expand(state: &PotemkinWeb, segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut has_tok = false;
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;
    let mut in_sq = false;
    let mut in_dq = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\'
            && !in_sq
            && let Some(&next) = chars.get(i + 1)
        {
            cur.push(next);
            has_tok = true;
            i += 2;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            has_tok = true;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            has_tok = true;
            i += 1;
            continue;
        }
        if ch == '$' && !in_sq {
            if chars.get(i + 1) == Some(&'?') {
                cur.push_str(&state.last_status.to_string());
                has_tok = true;
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'{') {
                let mut j = i + 2;
                let mut name = String::new();
                while j < chars.len() && chars[j] != '}' {
                    name.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() && chars[j] == '}' {
                    if let Some(v) = state.env.get(&name) {
                        cur.push_str(v);
                    }
                    has_tok = true;
                    i = j + 1;
                    continue;
                }
            }
            let mut j = i + 1;
            let mut name = String::new();
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                name.push(chars[j]);
                j += 1;
            }
            if !name.is_empty() {
                if let Some(v) = state.env.get(&name) {
                    cur.push_str(v);
                }
                has_tok = true;
                i = j;
                continue;
            }
        }
        if ch.is_ascii_whitespace() && !in_sq && !in_dq {
            if has_tok {
                tokens.push(std::mem::take(&mut cur));
                has_tok = false;
            }
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && (ch == '>' || ch == '<') {
            if has_tok {
                tokens.push(std::mem::take(&mut cur));
                has_tok = false;
            }
            if ch == '>' && chars.get(i + 1) == Some(&'>') {
                tokens.push(">>".to_owned());
                i += 2;
                continue;
            }
            tokens.push(ch.to_string());
            i += 1;
            continue;
        }
        cur.push(ch);
        has_tok = true;
        i += 1;
    }
    if has_tok {
        tokens.push(cur);
    }
    tokens
}

fn eval_pipeline(state: &mut PotemkinWeb, segment: &str) -> CmdOut {
    let stages = split_pipes(segment);
    let mut stdin_data = String::new();
    let mut last = CmdOut::ok("");
    for stage in stages {
        last = eval_single(state, &stage, &stdin_data);
        if last.delegated.is_some() {
            return last;
        }
        stdin_data = last.stdout.clone();
    }
    last
}

fn eval_single(state: &mut PotemkinWeb, stage: &str, piped_stdin: &str) -> CmdOut {
    let raw_tokens = tokenize_and_expand(state, stage);
    if raw_tokens.is_empty() {
        return CmdOut::ok("");
    }

    let mut args = Vec::new();
    let mut stdout_redir: Option<(String, bool)> = None;
    let mut stderr_redir: Option<(String, bool)> = None;
    let mut stdin_redir: Option<String> = None;
    let mut stderr_to_stdout = false;

    let mut i = 0;
    while i < raw_tokens.len() {
        match raw_tokens[i].as_str() {
            ">" | ">>" => {
                let append = raw_tokens[i] == ">>";
                if let Some(target) = raw_tokens.get(i + 1) {
                    stdout_redir = Some((target.clone(), append));
                    i += 2;
                    continue;
                }
            }
            "<" => {
                if let Some(target) = raw_tokens.get(i + 1) {
                    stdin_redir = Some(target.clone());
                    i += 2;
                    continue;
                }
            }
            "2>" => {
                if let Some(target) = raw_tokens.get(i + 1) {
                    stderr_redir = Some((target.clone(), false));
                    i += 2;
                    continue;
                }
            }
            "2>>" => {
                if let Some(target) = raw_tokens.get(i + 1) {
                    stderr_redir = Some((target.clone(), true));
                    i += 2;
                    continue;
                }
            }
            "2>&1" => {
                stderr_to_stdout = true;
                i += 1;
                continue;
            }
            other => {
                if other == "2"
                    && raw_tokens.get(i + 1).map(String::as_str) == Some(">")
                    && let Some(target) = raw_tokens.get(i + 2)
                {
                    stderr_redir = Some((target.clone(), false));
                    i += 3;
                    continue;
                }
                args.push(other.to_owned());
            }
        }
        i += 1;
    }

    if args.is_empty() {
        return CmdOut::ok("");
    }

    // Handle leading `VAR=VAL` assignment(s).
    if args.len() == 1
        && let Some((k, v)) = args[0].split_once('=')
        && !k.is_empty()
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        state.env.insert(k.to_owned(), v.to_owned());
        return CmdOut::ok("");
    }

    let mut effective_stdin = piped_stdin.to_owned();
    if let Some(in_path) = stdin_redir {
        match state.resolve_path(&in_path) {
            Ok(p) => match state.read_file_internal(&p, 1000, 1000) {
                Ok(bytes) => effective_stdin = String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => return CmdOut::err(1, format!("bash: {in_path}: {e}\n")),
            },
            Err(e) => return CmdOut::err(1, format!("bash: {in_path}: {e}\n")),
        }
    }

    let mut uid = 1000u32;
    let mut gid = 1000u32;
    let mut cmd_idx = 0usize;
    if args[0] == "sudo" {
        uid = 0;
        gid = 0;
        cmd_idx = 1;
        while cmd_idx < args.len() && args[cmd_idx].starts_with('-') {
            cmd_idx += 1;
        }
        if cmd_idx >= args.len() {
            return CmdOut::ok("");
        }
    }

    let cmd = args[cmd_idx].clone();
    let rest = &args[cmd_idx + 1..];

    let mut out = dispatch_builtin(state, &cmd, rest, &effective_stdin, uid, gid);

    if stderr_to_stdout && !out.stderr.is_empty() {
        out.stdout.push_str(&out.stderr);
        out.stderr.clear();
    }

    if let Some((path, append)) = stdout_redir
        && let Ok(resolved) = state.resolve_path(&path)
    {
        if let Err(e) =
            state.write_file_internal(&resolved, out.stdout.as_bytes(), append, uid, gid)
        {
            out.stderr.push_str(&format!("bash: {path}: {e}\n"));
            out.code = 1;
        } else {
            out.stdout.clear();
        }
    }
    if let Some((path, append)) = stderr_redir
        && let Ok(resolved) = state.resolve_path(&path)
    {
        if let Err(e) =
            state.write_file_internal(&resolved, out.stderr.as_bytes(), append, uid, gid)
        {
            out.stderr = format!("bash: {path}: {e}\n");
            out.code = 1;
        } else {
            out.stderr.clear();
        }
    }
    out
}

fn dispatch_builtin(
    state: &mut PotemkinWeb,
    cmd: &str,
    args: &[String],
    stdin: &str,
    uid: u32,
    gid: u32,
) -> CmdOut {
    match cmd {
        "echo" => {
            let mut newline = true;
            let mut start = 0;
            if args.first().map(String::as_str) == Some("-n") {
                newline = false;
                start = 1;
            }
            let mut s = args[start..].join(" ");
            if newline {
                s.push('\n');
            }
            CmdOut::ok(s)
        }
        "pwd" => CmdOut::ok(format!("{}\n", state.cwd.as_str())),
        "cd" => {
            let target = args
                .first()
                .map(String::as_str)
                .unwrap_or_else(|| state.env.get("HOME").map(String::as_str).unwrap_or("/"));
            let resolved = match state.resolve_path(target) {
                Ok(p) => p,
                Err(e) => return CmdOut::err(1, format!("cd: {e}\n")),
            };
            let ctx = state.proc_ctx(uid, gid);
            match state.vfs.stat_with_ctx(&ctx, &resolved, true) {
                Ok(m) if m.file_type == FileType::Dir => {
                    state
                        .env
                        .insert("OLDPWD".to_owned(), state.cwd.as_str().to_owned());
                    state.cwd = resolved.clone();
                    state
                        .env
                        .insert("PWD".to_owned(), resolved.as_str().to_owned());
                    CmdOut::ok("")
                }
                Ok(_) => CmdOut::err(1, format!("cd: {target}: Not a directory\n")),
                Err(e) => CmdOut::err(1, format!("cd: {target}: {e}\n")),
            }
        }
        "uname" => {
            if args.iter().any(|a| a == "-a") {
                CmdOut::ok(
                    "Linux potemkin 6.8.0-potemkin #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n",
                )
            } else if args.iter().any(|a| a == "-r") {
                CmdOut::ok("6.8.0-potemkin\n")
            } else if args.iter().any(|a| a == "-m") {
                CmdOut::ok("x86_64\n")
            } else {
                CmdOut::ok("Linux\n")
            }
        }
        "whoami" => CmdOut::ok(if uid == 0 {
            "root\n".to_owned()
        } else {
            format!("{}\n", state.user)
        }),
        "id" => {
            if uid == 0 {
                CmdOut::ok("uid=0(root) gid=0(root) groups=0(root)\n")
            } else {
                CmdOut::ok(format!(
                    "uid={uid}({}) gid={gid}({}) groups={gid}({})\n",
                    state.user, state.user, state.user
                ))
            }
        }
        "hostname" => CmdOut::ok("potemkin\n"),
        "true" | ":" => CmdOut::ok(""),
        "false" => CmdOut::err(1, ""),
        "env" => {
            let mut s = String::new();
            for (k, v) in &state.env {
                s.push_str(&format!("{k}={v}\n"));
            }
            CmdOut::ok(s)
        }
        "export" => {
            for arg in args {
                if let Some((k, v)) = arg.split_once('=') {
                    state.env.insert(k.to_owned(), v.to_owned());
                }
            }
            CmdOut::ok("")
        }
        "unset" => {
            for arg in args {
                state.env.remove(arg);
            }
            CmdOut::ok("")
        }
        "ls" => builtin_ls(state, args, uid, gid),
        "cat" => builtin_cat(state, args, stdin, uid, gid),
        "mkdir" => builtin_mkdir(state, args, uid, gid),
        "touch" => builtin_touch(state, args, uid, gid),
        "rm" => builtin_rm(state, args, uid, gid),
        "rmdir" => builtin_rmdir(state, args, uid, gid),
        "cp" => builtin_cp(state, args, uid, gid),
        "mv" => builtin_mv(state, args, uid, gid),
        "ln" => builtin_ln(state, args, uid, gid),
        "readlink" => builtin_readlink(state, args, uid, gid),
        "stat" => builtin_stat(state, args, uid, gid),
        "head" => builtin_head(state, args, stdin, uid, gid),
        "tail" => builtin_tail(state, args, stdin, uid, gid),
        "wc" => builtin_wc(state, args, stdin, uid, gid),
        "grep" => builtin_grep(state, args, stdin, uid, gid),
        "sort" => builtin_sort(stdin),
        "uniq" => builtin_uniq(stdin),
        "basename" => {
            let Some(p) = args.first() else {
                return CmdOut::err(1, "basename: missing operand\n");
            };
            let base = p.trim_end_matches('/').rsplit('/').next().unwrap_or(p);
            let stripped = args
                .get(1)
                .and_then(|suf| base.strip_suffix(suf.as_str()))
                .unwrap_or(base);
            CmdOut::ok(format!("{stripped}\n"))
        }
        "dirname" => {
            let Some(p) = args.first() else {
                return CmdOut::err(1, "dirname: missing operand\n");
            };
            let trimmed = p.trim_end_matches('/');
            let dir = match trimmed.rsplit_once('/') {
                Some(("", _)) => "/",
                Some((d, _)) => d,
                None => ".",
            };
            CmdOut::ok(format!("{dir}\n"))
        }
        "which" => {
            let Some(target) = args.first() else {
                return CmdOut::err(1, "");
            };
            CmdOut::ok(format!("/usr/bin/{target}\n"))
        }
        "test" | "[" => builtin_test(state, args, uid, gid),
        "clear" => CmdOut::ok("\x1b[2J\x1b[H"),
        "help" => CmdOut::ok(
            "Potemkin Browser Faux Linux\n\
             Built-ins: ls, cd, pwd, cat, echo, mkdir, touch, rm, cp, mv, ln, readlink, stat,\n\
                        head, tail, wc, grep, sort, uniq, basename, dirname, uname, id, whoami,\n\
                        hostname, sudo, env, export, unset, test, which, clear, help\n\
             Audio:     aplay, play, speaker-test, arecord\n\
             Paths:     /workspace (RW), /home/<user> (RW), /tmp (RW), /etc, /proc, /sys, /dev/dsp\n",
        ),
        "aplay" | "play" => builtin_aplay(state, args, uid, gid),
        "speaker-test" => builtin_speaker_test(state, args),
        "arecord" => builtin_arecord(state, args, uid, gid),
        other => CmdOut {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
            delegated: Some(DelegatedCall {
                cmd: other.to_owned(),
                args: args.to_vec(),
                stdin: stdin.to_owned(),
            }),
        },
    }
}

fn builtin_ls(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let mut long = false;
    let mut show_all = false;
    let mut targets = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            if a.contains('l') {
                long = true;
            }
            if a.contains('a') {
                show_all = true;
            }
        } else {
            targets.push(a.as_str());
        }
    }
    if targets.is_empty() {
        targets.push(state.cwd.as_str());
    }
    let ctx = state.proc_ctx(uid, gid);
    let mut out = String::new();
    for target in targets {
        let resolved = match state.resolve_path(target) {
            Ok(p) => p,
            Err(e) => return CmdOut::err(1, format!("ls: {target}: {e}\n")),
        };
        let meta = match state.vfs.stat_with_ctx(&ctx, &resolved, true) {
            Ok(m) => m,
            Err(e) => return CmdOut::err(1, format!("ls: cannot access '{target}': {e}\n")),
        };
        if meta.file_type != FileType::Dir {
            if long {
                out.push_str(&format!("-{:o} {:>6} {}\n", meta.mode, meta.len, resolved));
            } else {
                out.push_str(&format!("{target}\n"));
            }
            continue;
        }
        let entries = match state.vfs.read_dir_with_ctx(&ctx, &resolved) {
            Ok(e) => e,
            Err(e) => return CmdOut::err(1, format!("ls: {target}: {e}\n")),
        };
        for entry in entries {
            if !show_all && entry.name.starts_with('.') {
                continue;
            }
            if long {
                let child = resolved.join(&entry.name).ok();
                let (mode, len) = child
                    .and_then(|p| state.vfs.stat_with_ctx(&ctx, &p, false).ok())
                    .map(|m| (m.mode, m.len))
                    .unwrap_or((0, 0));
                let kind_ch = match entry.file_type {
                    FileType::Dir => 'd',
                    FileType::Symlink => 'l',
                    FileType::CharDevice => 'c',
                    FileType::BlockDevice => 'b',
                    _ => '-',
                };
                out.push_str(&format!(
                    "{kind_ch} {:04o} {:>8} {}\n",
                    mode, len, entry.name
                ));
            } else {
                out.push_str(&format!("{}\n", entry.name));
            }
        }
    }
    CmdOut::ok(out)
}

fn builtin_cat(state: &PotemkinWeb, args: &[String], stdin: &str, uid: u32, gid: u32) -> CmdOut {
    if args.is_empty() {
        return CmdOut::ok(stdin.to_owned());
    }
    let mut out = String::new();
    for a in args {
        if a == "-" {
            out.push_str(stdin);
            continue;
        }
        let p = match state.resolve_path(a) {
            Ok(p) => p,
            Err(e) => return CmdOut::err(1, format!("cat: {a}: {e}\n")),
        };
        match state.read_file_internal(&p, uid, gid) {
            Ok(bytes) => out.push_str(&String::from_utf8_lossy(&bytes)),
            Err(e) => return CmdOut::err(1, format!("cat: {a}: {e}\n")),
        }
    }
    CmdOut::ok(out)
}

fn builtin_mkdir(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let parents = args.iter().any(|a| a == "-p");
    let ctx = state.proc_ctx(uid, gid);
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = match state.resolve_path(a) {
            Ok(p) => p,
            Err(e) => return CmdOut::err(1, format!("mkdir: {a}: {e}\n")),
        };
        if parents {
            let mut cur = VfsPath::root();
            for seg in p.as_str().split('/').filter(|s| !s.is_empty()) {
                if let Ok(next) = cur.join(seg) {
                    cur = next;
                    if state.vfs.stat_with_ctx(&ctx, &cur, true).is_err()
                        && let Err(e) = state.vfs.mkdir_with_ctx(&ctx, &cur, 0o755)
                    {
                        return CmdOut::err(1, format!("mkdir: {a}: {e}\n"));
                    }
                }
            }
        } else if let Err(e) = state.vfs.mkdir_with_ctx(&ctx, &p, 0o755) {
            return CmdOut::err(1, format!("mkdir: {a}: {e}\n"));
        }
    }
    CmdOut::ok("")
}

fn builtin_touch(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let ctx = state.proc_ctx(uid, gid);
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = match state.resolve_path(a) {
            Ok(p) => p,
            Err(e) => return CmdOut::err(1, format!("touch: {a}: {e}\n")),
        };
        if let Err(e) = state.vfs.open_with_ctx(
            &ctx,
            &p,
            OpenFlags {
                write: true,
                create: true,
                mode: 0o644,
                ..Default::default()
            },
        ) {
            return CmdOut::err(1, format!("touch: {a}: {e}\n"));
        }
    }
    CmdOut::ok("")
}

fn builtin_rm(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let force = args.iter().any(|a| a.starts_with('-') && a.contains('f'));
    let recursive = args
        .iter()
        .any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R')));
    let ctx = state.proc_ctx(uid, gid);
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = match state.resolve_path(a) {
            Ok(p) => p,
            Err(e) => {
                if force {
                    continue;
                }
                return CmdOut::err(1, format!("rm: {a}: {e}\n"));
            }
        };
        let meta = match state.vfs.stat_with_ctx(&ctx, &p, false) {
            Ok(m) => m,
            Err(e) => {
                if force {
                    continue;
                }
                return CmdOut::err(1, format!("rm: cannot remove '{a}': {e}\n"));
            }
        };
        let res = if meta.file_type == FileType::Dir {
            if recursive {
                remove_dir_recursive(state, &p, uid, gid)
            } else {
                Err(format!("rm: cannot remove '{a}': Is a directory\n"))
            }
        } else {
            state
                .vfs
                .unlink_with_ctx(&ctx, &p)
                .map_err(|e| format!("rm: {a}: {e}\n"))
        };
        if let Err(msg) = res
            && !force
        {
            return CmdOut::err(1, msg);
        }
    }
    CmdOut::ok("")
}

fn remove_dir_recursive(
    state: &PotemkinWeb,
    dir: &VfsPath,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    let ctx = state.proc_ctx(uid, gid);
    let entries = state
        .vfs
        .read_dir_with_ctx(&ctx, dir)
        .map_err(|e| e.to_string())?;
    for entry in entries {
        let child = dir.join(&entry.name).map_err(|e| e.to_string())?;
        if entry.file_type == FileType::Dir {
            remove_dir_recursive(state, &child, uid, gid)?;
        } else {
            state
                .vfs
                .unlink_with_ctx(&ctx, &child)
                .map_err(|e| e.to_string())?;
        }
    }
    state
        .vfs
        .rmdir_with_ctx(&ctx, dir)
        .map_err(|e| e.to_string())
}

fn builtin_rmdir(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let ctx = state.proc_ctx(uid, gid);
    for a in args {
        let p = match state.resolve_path(a) {
            Ok(p) => p,
            Err(e) => return CmdOut::err(1, format!("rmdir: {a}: {e}\n")),
        };
        if let Err(e) = state.vfs.rmdir_with_ctx(&ctx, &p) {
            return CmdOut::err(1, format!("rmdir: {a}: {e}\n"));
        }
    }
    CmdOut::ok("")
}

fn builtin_cp(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let positional: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    if positional.len() < 2 {
        return CmdOut::err(1, "cp: missing file operand\n");
    }
    let src = match state.resolve_path(positional[0]) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("cp: {e}\n")),
    };
    let dst = match state.resolve_path(positional[1]) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("cp: {e}\n")),
    };
    let bytes = match state.read_file_internal(&src, uid, gid) {
        Ok(b) => b,
        Err(e) => return CmdOut::err(1, format!("cp: {}: {e}\n", positional[0])),
    };
    if let Err(e) = state.write_file_internal(&dst, &bytes, false, uid, gid) {
        return CmdOut::err(1, format!("cp: {}: {e}\n", positional[1]));
    }
    CmdOut::ok("")
}

fn builtin_mv(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    if args.len() < 2 {
        return CmdOut::err(1, "mv: missing file operand\n");
    }
    let src = match state.resolve_path(&args[0]) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("mv: {e}\n")),
    };
    let dst = match state.resolve_path(&args[1]) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("mv: {e}\n")),
    };
    let ctx = state.proc_ctx(uid, gid);
    if let Err(e) = state.vfs.rename_with_ctx(&ctx, &src, &dst) {
        return CmdOut::err(1, format!("mv: {e}\n"));
    }
    CmdOut::ok("")
}

fn builtin_ln(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let sym = args.iter().any(|a| a == "-s");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    if !sym || pos.len() < 2 {
        return CmdOut::err(1, "ln: usage: ln -s TARGET LINK\n");
    }
    let link = match state.resolve_path(pos[1]) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("ln: {e}\n")),
    };
    let ctx = state.proc_ctx(uid, gid);
    if let Err(e) = state.vfs.symlink_with_ctx(&ctx, pos[0], &link) {
        return CmdOut::err(1, format!("ln: {e}\n"));
    }
    CmdOut::ok("")
}

fn builtin_readlink(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let Some(raw) = args.first() else {
        return CmdOut::err(1, "readlink: missing operand\n");
    };
    let p = match state.resolve_path(raw) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("readlink: {e}\n")),
    };
    let ctx = state.proc_ctx(uid, gid);
    match state.vfs.readlink_with_ctx(&ctx, &p) {
        Ok(t) => CmdOut::ok(format!("{t}\n")),
        Err(e) => CmdOut::err(1, format!("readlink: {e}\n")),
    }
}

fn builtin_stat(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let Some(raw) = args.first() else {
        return CmdOut::err(1, "stat: missing operand\n");
    };
    let p = match state.resolve_path(raw) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("stat: {e}\n")),
    };
    let ctx = state.proc_ctx(uid, gid);
    match state.vfs.stat_with_ctx(&ctx, &p, true) {
        Ok(m) => CmdOut::ok(format!(
            "  File: {}\n  Size: {}\tType: {}\nAccess: ({:04o})  Uid: {}  Gid: {}\n",
            p.as_str(),
            m.len,
            file_type_label(m.file_type),
            m.mode,
            m.uid,
            m.gid
        )),
        Err(e) => CmdOut::err(1, format!("stat: {e}\n")),
    }
}

fn read_input_arg_or_stdin(
    state: &PotemkinWeb,
    file_arg: Option<&str>,
    stdin: &str,
    uid: u32,
    gid: u32,
) -> Result<String, String> {
    match file_arg {
        Some(path) if path != "-" => {
            let p = state.resolve_path(path)?;
            let b = state.read_file_internal(&p, uid, gid)?;
            Ok(String::from_utf8_lossy(&b).into_owned())
        }
        _ => Ok(stdin.to_owned()),
    }
}

fn builtin_head(state: &PotemkinWeb, args: &[String], stdin: &str, uid: u32, gid: u32) -> CmdOut {
    let mut n = 10usize;
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n"
            && let Some(v) = args.get(i + 1)
            && let Ok(parsed) = v.parse::<usize>()
        {
            n = parsed;
            i += 2;
            continue;
        }
        file = Some(args[i].as_str());
        i += 1;
    }
    match read_input_arg_or_stdin(state, file, stdin, uid, gid) {
        Ok(text) => {
            let mut out = String::new();
            for line in text.lines().take(n) {
                out.push_str(line);
                out.push('\n');
            }
            CmdOut::ok(out)
        }
        Err(e) => CmdOut::err(1, format!("head: {e}\n")),
    }
}

fn builtin_tail(state: &PotemkinWeb, args: &[String], stdin: &str, uid: u32, gid: u32) -> CmdOut {
    let mut n = 10usize;
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n"
            && let Some(v) = args.get(i + 1)
            && let Ok(parsed) = v.parse::<usize>()
        {
            n = parsed;
            i += 2;
            continue;
        }
        file = Some(args[i].as_str());
        i += 1;
    }
    match read_input_arg_or_stdin(state, file, stdin, uid, gid) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(n);
            let mut out = String::new();
            for line in &lines[start..] {
                out.push_str(line);
                out.push('\n');
            }
            CmdOut::ok(out)
        }
        Err(e) => CmdOut::err(1, format!("tail: {e}\n")),
    }
}

fn builtin_wc(state: &PotemkinWeb, args: &[String], stdin: &str, uid: u32, gid: u32) -> CmdOut {
    let lines_only = args.iter().any(|a| a == "-l");
    let words_only = args.iter().any(|a| a == "-w");
    let bytes_only = args.iter().any(|a| a == "-c");
    let file = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str);
    match read_input_arg_or_stdin(state, file, stdin, uid, gid) {
        Ok(text) => {
            let lc = text.lines().count();
            let wc = text.split_whitespace().count();
            let bc = text.len();
            if lines_only {
                CmdOut::ok(format!("{lc}\n"))
            } else if words_only {
                CmdOut::ok(format!("{wc}\n"))
            } else if bytes_only {
                CmdOut::ok(format!("{bc}\n"))
            } else {
                CmdOut::ok(format!("{lc:>7} {wc:>7} {bc:>7}\n"))
            }
        }
        Err(e) => CmdOut::err(1, format!("wc: {e}\n")),
    }
}

fn builtin_grep(state: &PotemkinWeb, args: &[String], stdin: &str, uid: u32, gid: u32) -> CmdOut {
    let insensitive = args.iter().any(|a| a == "-i");
    let invert = args.iter().any(|a| a == "-v");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let Some(&pat) = pos.first() else {
        return CmdOut::err(2, "grep: missing pattern\n");
    };
    let text = match read_input_arg_or_stdin(state, pos.get(1).copied(), stdin, uid, gid) {
        Ok(t) => t,
        Err(e) => return CmdOut::err(2, format!("grep: {e}\n")),
    };
    let needle = if insensitive {
        pat.to_ascii_lowercase()
    } else {
        pat.to_owned()
    };
    let mut out = String::new();
    let mut matched = false;
    for line in text.lines() {
        let hay = if insensitive {
            line.to_ascii_lowercase()
        } else {
            line.to_owned()
        };
        let hit = hay.contains(&needle);
        if hit != invert {
            out.push_str(line);
            out.push('\n');
            matched = true;
        }
    }
    CmdOut {
        code: if matched { 0 } else { 1 },
        stdout: out,
        stderr: String::new(),
        delegated: None,
    }
}

fn builtin_sort(stdin: &str) -> CmdOut {
    let mut lines: Vec<&str> = stdin.lines().collect();
    lines.sort_unstable();
    let mut out = String::new();
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    CmdOut::ok(out)
}

fn builtin_uniq(stdin: &str) -> CmdOut {
    let mut seen = BTreeSet::new();
    let mut prev: Option<&str> = None;
    let mut out = String::new();
    for l in stdin.lines() {
        if prev != Some(l) {
            out.push_str(l);
            out.push('\n');
            prev = Some(l);
            seen.insert(l);
        }
    }
    let _ = seen;
    CmdOut::ok(out)
}

fn builtin_test(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let mut slice = args;
    if slice.last().map(String::as_str) == Some("]") {
        slice = &slice[..slice.len().saturating_sub(1)];
    }
    let ctx = state.proc_ctx(uid, gid);
    let ok = match slice {
        [] => false,
        [s] => !s.is_empty(),
        [flag, path] if flag == "-e" => state
            .resolve_path(path)
            .ok()
            .and_then(|p| state.vfs.stat_with_ctx(&ctx, &p, true).ok())
            .is_some(),
        [flag, path] if flag == "-f" => state
            .resolve_path(path)
            .ok()
            .and_then(|p| state.vfs.stat_with_ctx(&ctx, &p, true).ok())
            .is_some_and(|m| m.file_type == FileType::File),
        [flag, path] if flag == "-d" => state
            .resolve_path(path)
            .ok()
            .and_then(|p| state.vfs.stat_with_ctx(&ctx, &p, true).ok())
            .is_some_and(|m| m.file_type == FileType::Dir),
        [flag, path] if flag == "-c" => state
            .resolve_path(path)
            .ok()
            .and_then(|p| state.vfs.stat_with_ctx(&ctx, &p, true).ok())
            .is_some_and(|m| m.file_type == FileType::CharDevice),
        [flag, s] if flag == "-z" => s.is_empty(),
        [flag, s] if flag == "-n" => !s.is_empty(),
        [a, op, b] if op == "=" || op == "==" => a == b,
        [a, op, b] if op == "!=" => a != b,
        _ => false,
    };
    CmdOut {
        code: if ok { 0 } else { 1 },
        stdout: String::new(),
        stderr: String::new(),
        delegated: None,
    }
}

fn builtin_aplay(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    if args.iter().any(|a| a == "-l" || a == "-L") {
        let devs = state
            .audio_backend
            .list_devices(&state.audio_policy)
            .unwrap_or_default();
        let mut s = String::new();
        for (i, d) in devs.iter().enumerate() {
            s.push_str(&format!(
                "card {i}: {} [{:?}], {} Hz, {} ch\n",
                d.name, d.kind, d.default_sample_rate, d.channels
            ));
        }
        return CmdOut::ok(s);
    }
    let Some(raw) = args.iter().find(|a| !a.starts_with('-')) else {
        return CmdOut::err(1, "Usage: aplay [-l] FILE.wav\n");
    };
    let p = match state.resolve_path(raw) {
        Ok(p) => p,
        Err(e) => return CmdOut::err(1, format!("aplay: {raw}: {e}\n")),
    };
    let bytes = match state.read_file_internal(&p, uid, gid) {
        Ok(b) => b,
        Err(e) => return CmdOut::err(1, format!("aplay: {raw}: {e}\n")),
    };
    let (spec, samples) = match decode_wav(&bytes) {
        Ok(v) => v,
        Err(e) => return CmdOut::err(1, format!("aplay: invalid WAV: {e}\n")),
    };
    match state
        .audio_backend
        .play_pcm(spec, &samples, &state.audio_policy)
    {
        Ok(stats) => CmdOut::ok(format!(
            "Playing WAVE: {} Hz, {} ch, {} frames ({} ms)\n",
            stats.sample_rate, stats.channels, stats.frames_played, stats.duration_ms
        )),
        Err(e) => CmdOut::err(1, format!("aplay: {e}\n")),
    }
}

fn builtin_speaker_test(state: &PotemkinWeb, args: &[String]) -> CmdOut {
    let mut freq = 440.0f32;
    let mut dur_ms = 250u64;
    let mut rate = 44_100u32;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--frequency" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(parsed) = v.parse::<f32>()
                {
                    freq = parsed.clamp(20.0, 20_000.0);
                    i += 1;
                }
            }
            "-d" | "--duration-ms" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u64>()
                {
                    dur_ms = parsed.clamp(10, 5000);
                    i += 1;
                }
            }
            "-r" | "--rate" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u32>()
                {
                    rate = parsed.clamp(8_000, 96_000);
                    i += 1;
                }
            }
            "-t" => {
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let samples = generate_sine_wave(freq, Duration::from_millis(dur_ms), rate);
    let spec = AudioStreamSpec {
        sample_rate: rate,
        channels: 1,
    };
    match state
        .audio_backend
        .play_pcm(spec, &samples, &state.audio_policy)
    {
        Ok(stats) => CmdOut::ok(format!(
            "speaker-test: queued {} Hz sine ({} ms, {} frames) for Web Audio\n",
            freq, stats.duration_ms, stats.frames_played
        )),
        Err(e) => CmdOut::err(1, format!("speaker-test: {e}\n")),
    }
}

fn builtin_arecord(state: &PotemkinWeb, args: &[String], uid: u32, gid: u32) -> CmdOut {
    let mut secs = 0.5f64;
    let mut rate = 44_100u32;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(parsed) = v.parse::<f64>()
                {
                    secs = parsed.clamp(0.01, 10.0);
                    i += 1;
                }
            }
            "-r" => {
                if let Some(v) = args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u32>()
                {
                    rate = parsed.clamp(8_000, 96_000);
                    i += 1;
                }
            }
            other => {
                out_path = Some(other);
            }
        }
        i += 1;
    }
    let spec = AudioStreamSpec {
        sample_rate: rate,
        channels: 1,
    };
    match state
        .audio_backend
        .record_pcm(spec, Duration::from_secs_f64(secs), &state.audio_policy)
    {
        Ok(samples) => {
            let wav = encode_wav(spec, &samples);
            if let Some(raw) = out_path {
                match state.resolve_path(raw) {
                    Ok(p) => {
                        if let Err(e) = state.write_file_internal(&p, &wav, false, uid, gid) {
                            return CmdOut::err(1, format!("arecord: {raw}: {e}\n"));
                        }
                    }
                    Err(e) => return CmdOut::err(1, format!("arecord: {raw}: {e}\n")),
                }
            }
            CmdOut::ok(format!("Recorded {} frames\n", samples.len()))
        }
        Err(AudioError::CaptureDenied) => {
            CmdOut::err(1, "arecord: EACCES: audio capture denied by host policy\n")
        }
        Err(e) => CmdOut::err(1, format!("arecord: {e}\n")),
    }
}
