use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use potemkin_vfs::{FileType, OpenFlags, VfsPath};

use crate::RuntimeError;
use crate::proc::{VirtualFd, VirtualProcessGuard, read_fd_chunk, read_fd_until, write_fd_all};
use crate::shell::arith::eval_arith_expr;
use crate::shell::eval::{eval_script_in_state, invoke_command_name};
use crate::shell::expand::{decode_ansi_c, shell_quote, split_ifs_for_read};
use crate::shell::state::{
    ControlFlow, ShellState, ShellVar, TrapSignal, VarValue, read_vfs_text, resolve_vfs_path,
};
use crate::shell::test_eval::eval_test_expr;

/// Outcome of executing a shell builtin.
pub struct BuiltinOutcome {
    pub code: i32,
    pub flow: ControlFlow,
}

impl BuiltinOutcome {
    fn status(code: i32) -> Self {
        Self {
            code,
            flow: ControlFlow::None,
        }
    }

    fn with_flow(code: i32, flow: ControlFlow) -> Self {
        Self { code, flow }
    }
}

/// Check if `name` is a POSIX special builtin (changes persistent state & variable assignments).
pub fn is_special_builtin(name: &str) -> bool {
    matches!(
        name,
        ":" | "."
            | "source"
            | "break"
            | "continue"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "readonly"
            | "return"
            | "set"
            | "shift"
            | "trap"
            | "unset"
    )
}

/// Check if `name` is handled as a shell builtin or virtual Linux system command.
pub fn is_builtin(name: &str) -> bool {
    is_special_builtin(name)
        || matches!(
            name,
            "true"
                | "false"
                | "cd"
                | "pwd"
                | "pushd"
                | "popd"
                | "dirs"
                | "echo"
                | "printf"
                | "read"
                | "local"
                | "declare"
                | "typeset"
                | "shopt"
                | "test"
                | "["
                | "which"
                | "type"
                | "command"
                | "umask"
                | "alias"
                | "unalias"
                | "wait"
                | "jobs"
                | "let"
                | "getopts"
                | "xargs"
                | "sudo"
                | "su"
                | "id"
                | "whoami"
                | "groups"
                | "uname"
                | "hostname"
                | "nproc"
                | "uptime"
                | "ps"
                | "free"
                | "df"
                | "mount"
                | "lsblk"
                | "chmod"
        )
}

async fn write_out(state: &ShellState, s: &str) -> Result<(), RuntimeError> {
    if let Some(fd) = state.fd_table.get(1) {
        write_fd_all(fd, s.as_bytes()).await?;
    }
    Ok(())
}

async fn write_err(state: &ShellState, s: &str) -> Result<(), RuntimeError> {
    if let Some(fd) = state.fd_table.get(2) {
        write_fd_all(fd, s.as_bytes()).await?;
    }
    Ok(())
}

/// Execute a builtin command if `name` is a known builtin, returning `Ok(None)` otherwise.
pub fn try_exec_builtin<'a>(
    state: &'a mut ShellState,
    name: &'a str,
    args: &'a [String],
    allow_functions_in_type: bool,
) -> Pin<Box<dyn Future<Output = Result<Option<BuiltinOutcome>, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        if !is_builtin(name) {
            return Ok(None);
        }
        let outcome = match name {
            ":" | "true" => BuiltinOutcome::status(0),
            "false" => BuiltinOutcome::status(1),
            "cd" => builtin_cd(state, args).await?,
            "pwd" => builtin_pwd(state, args).await?,
            "pushd" => builtin_pushd(state, args).await?,
            "popd" => builtin_popd(state, args).await?,
            "dirs" => builtin_dirs(state).await?,
            "echo" => builtin_echo(state, args).await?,
            "printf" => builtin_printf(state, args).await?,
            "export" => builtin_export(state, args).await?,
            "readonly" => builtin_readonly(state, args).await?,
            "local" => builtin_declare(state, args, true).await?,
            "declare" | "typeset" => builtin_declare(state, args, false).await?,
            "unset" => builtin_unset(state, args).await?,
            "set" => builtin_set(state, args).await?,
            "shopt" => builtin_shopt(state, args).await?,
            "shift" => builtin_shift(state, args).await?,
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(state.last_status);
                BuiltinOutcome::with_flow(code & 0xff, ControlFlow::Exit(code & 0xff))
            }
            "return" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(state.last_status);
                BuiltinOutcome::with_flow(code & 0xff, ControlFlow::Return(code & 0xff))
            }
            "break" => {
                let n = args
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);
                BuiltinOutcome::with_flow(0, ControlFlow::Break(n))
            }
            "continue" => {
                let n = args
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .max(1);
                BuiltinOutcome::with_flow(0, ControlFlow::Continue(n))
            }
            "read" => builtin_read(state, args).await?,
            "test" => builtin_test(state, args, false).await?,
            "[" => builtin_test(state, args, true).await?,
            "which" => builtin_which(state, args).await?,
            "type" => builtin_type(state, args, allow_functions_in_type).await?,
            "command" => builtin_command(state, args).await?,
            "umask" => builtin_umask(state, args).await?,
            "alias" => builtin_alias(state, args).await?,
            "unalias" => builtin_unalias(state, args).await?,
            "source" | "." => builtin_source(state, args).await?,
            "eval" => builtin_eval(state, args).await?,
            "exec" => builtin_exec(state, args).await?,
            "trap" => builtin_trap(state, args).await?,
            "wait" => builtin_wait(state, args).await?,
            "jobs" => builtin_jobs(state, args).await?,
            "let" => builtin_let(state, args).await?,
            "getopts" => builtin_getopts(state, args).await?,
            "xargs" => builtin_xargs(state, args).await?,
            // Virtual Linux privilege & telemetry commands:
            "sudo" => builtin_sudo(state, args).await?,
            "su" => builtin_su(state, args).await?,
            "id" => builtin_id(state, args).await?,
            "whoami" => builtin_whoami(state).await?,
            "groups" => builtin_groups(state, args).await?,
            "uname" => builtin_uname(state, args).await?,
            "hostname" => builtin_hostname(state, args).await?,
            "nproc" => builtin_nproc(state).await?,
            "uptime" => builtin_uptime(state, args).await?,
            "ps" => builtin_ps(state, args).await?,
            "free" => builtin_free(state, args).await?,
            "df" => builtin_df(state, args).await?,
            "mount" => builtin_mount(state).await?,
            "lsblk" => builtin_lsblk(state).await?,
            "chmod" => builtin_chmod(state, args).await?,
            _ => return Ok(None),
        };
        Ok(Some(outcome))
    })
}

async fn builtin_cd(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut physical = false;
    let mut target_arg: Option<&str> = None;
    let mut idx = 0;
    while idx < args.len() {
        let a = &args[idx];
        if a == "--" {
            idx += 1;
            target_arg = args.get(idx).map(String::as_str);
            break;
        } else if a == "-P" {
            physical = true;
        } else if a == "-L" {
            physical = false;
        } else {
            target_arg = Some(a.as_str());
            break;
        }
        idx += 1;
    }

    let (target_str, print_new) = match target_arg {
        None => (state.home_dir().as_str().to_owned(), false),
        Some("-") => {
            let Some(old) = &state.old_pwd else {
                write_err(state, "cd: OLDPWD not set\n").await?;
                return Ok(BuiltinOutcome::status(1));
            };
            (old.as_str().to_owned(), true)
        }
        Some(s) => (s.to_owned(), false),
    };

    let candidate = match resolve_vfs_path(&state.cwd, &target_str) {
        Ok(p) => p,
        Err(e) => {
            write_err(state, &format!("cd: {target_str}: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    };

    let proc_info = state.proc_info();
    let meta = match state.vfs.stat_with_ctx(&proc_info, &candidate, true) {
        Ok(m) => m,
        Err(e) => {
            write_err(state, &format!("cd: {target_str}: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    };
    if meta.file_type != FileType::Dir {
        write_err(state, &format!("cd: {target_str}: Not a directory\n")).await?;
        return Ok(BuiltinOutcome::status(1));
    }

    let new_cwd = if physical {
        state
            .vfs
            .resolve_path_with_ctx(&proc_info, &candidate, true)
            .unwrap_or(candidate)
    } else {
        candidate
    };

    state.old_pwd = Some(state.cwd.clone());
    state.cwd = new_cwd.clone();
    if let Some(top) = state.dir_stack.first_mut() {
        *top = new_cwd.clone();
    } else {
        state.dir_stack.push(new_cwd.clone());
    }
    let _ = state.set_scalar("PWD", new_cwd.as_str().to_owned());
    if let Some(old) = &state.old_pwd {
        let _ = state.set_scalar("OLDPWD", old.as_str().to_owned());
    }
    state.proc_table.update_process(
        state.current_pid,
        state.uid,
        state.gid,
        state.umask,
        &state.cwd,
        &state.fd_table,
    );
    if print_new {
        write_out(state, &format!("{}\n", state.cwd)).await?;
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_pwd(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let physical = args.iter().any(|a| a == "-P");
    let path = if physical {
        state
            .vfs
            .resolve_path_with_ctx(&state.proc_info(), &state.cwd, true)
            .unwrap_or_else(|_| state.cwd.clone())
    } else {
        state.cwd.clone()
    };
    write_out(state, &format!("{path}\n")).await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_pushd(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let Some(dir_arg) = args.first() else {
        if state.dir_stack.len() < 2 {
            write_err(state, "pushd: no other directory\n").await?;
            return Ok(BuiltinOutcome::status(1));
        }
        state.dir_stack.swap(0, 1);
        let top = state.dir_stack[0].clone();
        state.old_pwd = Some(state.cwd.clone());
        state.cwd = top;
        builtin_dirs(state).await?;
        return Ok(BuiltinOutcome::status(0));
    };
    let candidate = match resolve_vfs_path(&state.cwd, dir_arg) {
        Ok(p) => p,
        Err(e) => {
            write_err(state, &format!("pushd: {dir_arg}: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    };
    let proc_info = state.proc_info();
    if !state
        .vfs
        .stat_with_ctx(&proc_info, &candidate, true)
        .is_ok_and(|m| m.file_type == FileType::Dir)
    {
        write_err(state, &format!("pushd: {dir_arg}: Not a directory\n")).await?;
        return Ok(BuiltinOutcome::status(1));
    }
    state.old_pwd = Some(state.cwd.clone());
    state.cwd = candidate.clone();
    state.dir_stack.insert(0, candidate);
    builtin_dirs(state).await
}

async fn builtin_popd(
    state: &mut ShellState,
    _args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if state.dir_stack.len() <= 1 {
        write_err(state, "popd: directory stack empty\n").await?;
        return Ok(BuiltinOutcome::status(1));
    }
    state.dir_stack.remove(0);
    let next = state.dir_stack[0].clone();
    state.old_pwd = Some(state.cwd.clone());
    state.cwd = next;
    builtin_dirs(state).await
}

async fn builtin_dirs(state: &ShellState) -> Result<BuiltinOutcome, RuntimeError> {
    let items: Vec<&str> = state.dir_stack.iter().map(VfsPath::as_str).collect();
    write_out(state, &format!("{}\n", items.join(" "))).await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_echo(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let mut newline = true;
    let mut escape = false;
    let mut idx = 0;

    while idx < args.len() {
        let a = &args[idx];
        if a.starts_with('-') && a.len() > 1 && a[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'))
        {
            for c in a[1..].chars() {
                match c {
                    'n' => newline = false,
                    'e' => escape = true,
                    'E' => escape = false,
                    _ => {}
                }
            }
            idx += 1;
        } else {
            break;
        }
    }

    let joined = args[idx..].join(" ");
    let mut out = if escape {
        let (text, stop) = decode_echo_escapes(&joined);
        if stop {
            newline = false;
        }
        text
    } else {
        joined
    };
    if newline {
        out.push('\n');
    }
    write_out(state, &out).await?;
    Ok(BuiltinOutcome::status(0))
}

fn decode_echo_escapes(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('c') => return (out, true),
            Some('e' | 'E') => out.push('\x1b'),
            Some('f') => out.push('\x0c'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('v') => out.push('\x0b'),
            Some('\\') => out.push('\\'),
            Some('0') => {
                let mut oct = String::new();
                for _ in 0..3 {
                    if let Some(&d) = chars.peek()
                        && ('0'..='7').contains(&d)
                    {
                        oct.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                let val = if oct.is_empty() {
                    0
                } else {
                    u8::from_str_radix(&oct, 8).unwrap_or(0)
                };
                out.push(val as char);
            }
            Some('x') => {
                let mut hex = String::new();
                for _ in 0..2 {
                    if let Some(&d) = chars.peek()
                        && d.is_ascii_hexdigit()
                    {
                        hex.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Ok(val) = u8::from_str_radix(&hex, 16) {
                    out.push(val as char);
                } else {
                    out.push_str("\\x");
                    out.push_str(&hex);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    (out, false)
}

async fn builtin_printf(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut idx = 0;
    let mut target_var: Option<String> = None;
    if args.get(idx).map(String::as_str) == Some("-v") {
        idx += 1;
        let Some(vname) = args.get(idx) else {
            write_err(state, "printf: -v: option requires an argument\n").await?;
            return Ok(BuiltinOutcome::status(2));
        };
        target_var = Some(vname.clone());
        idx += 1;
    }
    if args.get(idx).map(String::as_str) == Some("--") {
        idx += 1;
    }
    let Some(fmt) = args.get(idx) else {
        write_err(state, "printf: usage: printf [-v var] format [arguments]\n").await?;
        return Ok(BuiltinOutcome::status(2));
    };
    let val_args = &args[idx + 1..];
    let mut arg_pos = 0usize;
    let mut out = String::new();

    loop {
        let start_pos = arg_pos;
        let chunk = format_once(fmt, val_args, &mut arg_pos);
        out.push_str(&chunk);
        if arg_pos >= val_args.len() || arg_pos == start_pos {
            break;
        }
    }

    if let Some(vname) = target_var {
        if let Err(e) = state.set_scalar(&vname, out) {
            write_err(state, &format!("printf: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    } else {
        write_out(state, &out).await?;
    }
    Ok(BuiltinOutcome::status(0))
}

fn format_once(fmt: &str, args: &[String], arg_pos: &mut usize) -> String {
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            let mut seq = String::from("\\");
            i += 1;
            if i < chars.len() {
                seq.push(chars[i]);
                if chars[i] == 'x' {
                    for _ in 0..2 {
                        if i + 1 < chars.len() && chars[i + 1].is_ascii_hexdigit() {
                            i += 1;
                            seq.push(chars[i]);
                        }
                    }
                } else if ('0'..='7').contains(&chars[i]) {
                    for _ in 0..2 {
                        if i + 1 < chars.len() && ('0'..='7').contains(&chars[i + 1]) {
                            i += 1;
                            seq.push(chars[i]);
                        }
                    }
                }
                i += 1;
            }
            out.push_str(&decode_ansi_c(&seq));
            continue;
        }
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i < chars.len() && chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut left_align = false;
        let mut zero_pad = false;
        while i < chars.len() && matches!(chars[i], '-' | '+' | ' ' | '0' | '#') {
            if chars[i] == '-' {
                left_align = true;
            }
            if chars[i] == '0' {
                zero_pad = true;
            }
            i += 1;
        }
        let mut width_str = String::new();
        while i < chars.len() && chars[i].is_ascii_digit() {
            width_str.push(chars[i]);
            i += 1;
        }
        let width: usize = width_str.parse().unwrap_or(0);
        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut ps = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                ps.push(chars[i]);
                i += 1;
            }
            prec = Some(ps.parse().unwrap_or(0));
        }
        let spec = chars.get(i).copied().unwrap_or('s');
        if i < chars.len() {
            i += 1;
        }
        let raw_arg = args.get(*arg_pos).map(String::as_str).unwrap_or("");
        if *arg_pos < args.len() {
            *arg_pos += 1;
        }
        let formatted = match spec {
            's' => {
                let mut s = raw_arg.to_owned();
                if let Some(p) = prec {
                    s = s.chars().take(p).collect();
                }
                pad_field(&s, width, left_align, ' ')
            }
            'b' => {
                let (decoded, _) = decode_echo_escapes(raw_arg);
                pad_field(&decoded, width, left_align, ' ')
            }
            'c' => {
                let ch = raw_arg
                    .chars()
                    .next()
                    .map(|c| c.to_string())
                    .unwrap_or_default();
                pad_field(&ch, width, left_align, ' ')
            }
            'q' => pad_field(&shell_quote(raw_arg), width, left_align, ' '),
            'd' | 'i' => {
                let n = parse_printf_int(raw_arg);
                let s = format_signed_int(n, prec);
                let pad_ch = if zero_pad && !left_align && prec.is_none() {
                    '0'
                } else {
                    ' '
                };
                pad_signed_field(&s, width, left_align, pad_ch)
            }
            'u' => {
                let n = parse_printf_int(raw_arg) as u64;
                let s = format_unsigned_radix(n, 10, false, prec);
                let pad_ch = if zero_pad && !left_align && prec.is_none() {
                    '0'
                } else {
                    ' '
                };
                pad_field(&s, width, left_align, pad_ch)
            }
            'x' => {
                let n = parse_printf_int(raw_arg) as u64;
                let s = format_unsigned_radix(n, 16, false, prec);
                let pad_ch = if zero_pad && !left_align && prec.is_none() {
                    '0'
                } else {
                    ' '
                };
                pad_field(&s, width, left_align, pad_ch)
            }
            'X' => {
                let n = parse_printf_int(raw_arg) as u64;
                let s = format_unsigned_radix(n, 16, true, prec);
                let pad_ch = if zero_pad && !left_align && prec.is_none() {
                    '0'
                } else {
                    ' '
                };
                pad_field(&s, width, left_align, pad_ch)
            }
            'o' => {
                let n = parse_printf_int(raw_arg) as u64;
                let s = format_unsigned_radix(n, 8, false, prec);
                let pad_ch = if zero_pad && !left_align && prec.is_none() {
                    '0'
                } else {
                    ' '
                };
                pad_field(&s, width, left_align, pad_ch)
            }
            'f' | 'F' => {
                let v: f64 = raw_arg.trim().parse().unwrap_or(0.0);
                let p = prec.unwrap_or(6);
                let s = format!("{v:.p$}");
                pad_field(&s, width, left_align, ' ')
            }
            _ => raw_arg.to_owned(),
        };
        out.push_str(&formatted);
    }
    out
}

fn format_signed_int(n: i64, prec: Option<usize>) -> String {
    if prec == Some(0) && n == 0 {
        return String::new();
    }
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let padded = match prec {
        Some(p) if digits.len() < p => {
            let z: String = std::iter::repeat_n('0', p - digits.len()).collect();
            format!("{z}{digits}")
        }
        _ => digits,
    };
    if neg { format!("-{padded}") } else { padded }
}

fn format_unsigned_radix(n: u64, radix: u32, upper: bool, prec: Option<usize>) -> String {
    if prec == Some(0) && n == 0 {
        return String::new();
    }
    let digits = match (radix, upper) {
        (8, _) => format!("{n:o}"),
        (16, false) => format!("{n:x}"),
        (16, true) => format!("{n:X}"),
        _ => n.to_string(),
    };
    match prec {
        Some(p) if digits.len() < p => {
            let z: String = std::iter::repeat_n('0', p - digits.len()).collect();
            format!("{z}{digits}")
        }
        _ => digits,
    }
}

fn pad_signed_field(s: &str, width: usize, left: bool, ch: char) -> String {
    if ch == '0'
        && !left
        && let Some(rest) = s.strip_prefix('-')
    {
        let len = s.chars().count();
        if len < width {
            let pad: String = std::iter::repeat_n('0', width - len).collect();
            return format!("-{pad}{rest}");
        }
    }
    pad_field(s, width, left, ch)
}

fn parse_printf_int(s: &str) -> i64 {
    if let Some(rest) = s.strip_prefix('\'').or_else(|| s.strip_prefix('"'))
        && let Some(ch) = rest.chars().next()
    {
        return ch as u32 as i64;
    }
    let t = s.trim();
    if t.is_empty() {
        return 0;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).unwrap_or(0);
    }
    if let Some(oct) = t.strip_prefix('0')
        && !oct.is_empty()
        && oct.chars().all(|c| ('0'..='7').contains(&c))
    {
        return i64::from_str_radix(oct, 8).unwrap_or(0);
    }
    t.parse::<i64>().unwrap_or(0)
}

fn pad_field(s: &str, width: usize, left: bool, ch: char) -> String {
    let len = s.chars().count();
    if len >= width {
        return s.to_owned();
    }
    let pad: String = std::iter::repeat_n(ch, width - len).collect();
    if left {
        format!("{s}{pad}")
    } else {
        format!("{pad}{s}")
    }
}

async fn builtin_export(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut unexport = false;
    let mut print_mode = false;
    let mut items = Vec::new();
    for a in args {
        if a == "-n" {
            unexport = true;
        } else if a == "-p" {
            print_mode = true;
        } else if a != "--" {
            items.push(a.as_str());
        }
    }
    if items.is_empty() || print_mode {
        for (k, v) in &state.vars {
            if v.exported
                && let VarValue::Scalar(s) = &v.value
            {
                write_out(state, &format!("declare -x {k}={}\n", shell_quote(s))).await?;
            }
        }
        return Ok(BuiltinOutcome::status(0));
    }

    for item in items {
        if let Some((k, val)) = item.split_once('=') {
            if let Err(e) = state.set_scalar(k, val.to_owned()) {
                write_err(state, &format!("export: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
            if let Some(v) = state.vars.get_mut(k) {
                v.exported = !unexport;
            }
        } else if let Some(v) = state.vars.get_mut(item) {
            v.exported = !unexport;
        } else if !unexport {
            state
                .vars
                .insert(item.to_owned(), ShellVar::scalar(String::new(), true));
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_readonly(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut items = Vec::new();
    let mut print_mode = false;
    for a in args {
        if a == "-p" {
            print_mode = true;
        } else if a != "--" {
            items.push(a.as_str());
        }
    }
    if items.is_empty() || print_mode {
        for (k, v) in &state.vars {
            if v.readonly {
                write_out(
                    state,
                    &format!("declare -r {k}={}\n", shell_quote(&v.value.as_scalar())),
                )
                .await?;
            }
        }
        return Ok(BuiltinOutcome::status(0));
    }
    for item in items {
        if let Some((k, val)) = item.split_once('=') {
            if let Err(e) = state.set_scalar(k, val.to_owned()) {
                write_err(state, &format!("readonly: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
            if let Some(v) = state.vars.get_mut(k) {
                v.readonly = true;
            }
        } else if let Some(v) = state.vars.get_mut(item) {
            v.readonly = true;
        } else {
            let mut var = ShellVar::scalar(String::new(), false);
            var.readonly = true;
            state.vars.insert(item.to_owned(), var);
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_declare(
    state: &mut ShellState,
    args: &[String],
    is_local: bool,
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut opt_array = false;
    let mut opt_assoc = false;
    let mut opt_int = false;
    let mut opt_ro = false;
    let mut opt_exp = false;
    let mut opt_nameref = false;
    let mut opt_print = false;
    let mut items = Vec::new();

    for a in args {
        if a.starts_with('-') && a.len() > 1 && a != "--" {
            for c in a[1..].chars() {
                match c {
                    'a' => opt_array = true,
                    'A' => opt_assoc = true,
                    'i' => opt_int = true,
                    'r' => opt_ro = true,
                    'x' => opt_exp = true,
                    'n' => opt_nameref = true,
                    'p' => opt_print = true,
                    _ => {}
                }
            }
        } else if a != "--" {
            items.push(a.as_str());
        }
    }

    if items.is_empty() && !is_local {
        for (k, v) in &state.vars {
            write_out(
                state,
                &format!("{k}={}\n", shell_quote(&v.value.as_scalar())),
            )
            .await?;
        }
        return Ok(BuiltinOutcome::status(0));
    }

    for item in items {
        if opt_print && !item.contains('=') {
            if let Some(v) = state.vars.get(item) {
                write_out(
                    state,
                    &format!("declare -- {item}={}\n", shell_quote(&v.value.as_scalar())),
                )
                .await?;
            }
            continue;
        }
        let (name, val_opt) = if let Some((k, v)) = item.split_once('=') {
            (k, Some(v))
        } else {
            (item, None)
        };
        if is_local {
            state.mark_local(name);
        }
        if let Some(val) = val_opt {
            if let Err(e) = state.set_scalar(name, val.to_owned()) {
                write_err(state, &format!("declare: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        } else if !state.vars.contains_key(name) {
            let value = if opt_array {
                VarValue::IndexedArray(BTreeMap::new())
            } else if opt_assoc {
                VarValue::AssocArray(BTreeMap::new())
            } else {
                VarValue::Scalar(String::new())
            };
            state.vars.insert(
                name.to_owned(),
                ShellVar {
                    value,
                    exported: opt_exp,
                    readonly: opt_ro,
                    integer: opt_int,
                    nameref: opt_nameref,
                },
            );
            continue;
        }
        if let Some(v) = state.vars.get_mut(name) {
            if opt_array && !matches!(v.value, VarValue::IndexedArray(_)) {
                v.value = VarValue::IndexedArray(BTreeMap::new());
            }
            if opt_assoc && !matches!(v.value, VarValue::AssocArray(_)) {
                v.value = VarValue::AssocArray(BTreeMap::new());
            }
            if opt_int {
                v.integer = true;
            }
            if opt_ro {
                v.readonly = true;
            }
            if opt_exp {
                v.exported = true;
            }
            if opt_nameref {
                v.nameref = true;
            }
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_unset(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut unset_func = false;
    let mut names = Vec::new();
    for a in args {
        if a == "-f" {
            unset_func = true;
        } else if a == "-v" || a == "-n" || a == "--" {
            continue;
        } else {
            names.push(a.as_str());
        }
    }
    for name in names {
        if unset_func {
            state.functions.remove(name);
        } else if let Err(e) = state.unset_var(name) {
            write_err(state, &format!("unset: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_set(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() {
        for (k, v) in &state.vars {
            write_out(
                state,
                &format!("{k}={}\n", shell_quote(&v.value.as_scalar())),
            )
            .await?;
        }
        return Ok(BuiltinOutcome::status(0));
    }

    let mut idx = 0;
    while idx < args.len() {
        let a = &args[idx];
        if a == "--" {
            state.positional_args = args[idx + 1..].to_vec();
            return Ok(BuiltinOutcome::status(0));
        }
        if a == "-" {
            state.options.xtrace = false;
            state.options.verbose = false;
            if idx + 1 < args.len() {
                state.positional_args = args[idx + 1..].to_vec();
            }
            return Ok(BuiltinOutcome::status(0));
        }
        if a == "-o" || a == "+o" {
            let enable = a == "-o";
            if let Some(opt_name) = args.get(idx + 1) {
                if !state.options.set_named(opt_name, enable) {
                    write_err(state, &format!("set: {opt_name}: invalid option name\n")).await?;
                    return Ok(BuiltinOutcome::status(2));
                }
                idx += 2;
                continue;
            } else {
                for name in [
                    "allexport",
                    "errexit",
                    "noclobber",
                    "noglob",
                    "nounset",
                    "pipefail",
                    "posix",
                    "verbose",
                    "xtrace",
                ] {
                    let on = state.options.get_named(name).unwrap_or(false);
                    if enable {
                        let status = if on { "on" } else { "off" };
                        write_out(state, &format!("{name:<16}{status}\n")).await?;
                    } else {
                        let flag = if on { "-o" } else { "+o" };
                        write_out(state, &format!("set {flag} {name}\n")).await?;
                    }
                }
                return Ok(BuiltinOutcome::status(0));
            }
        }
        if (a.starts_with('-') || a.starts_with('+')) && a.len() > 1 {
            let enable = a.starts_with('-');
            for ch in a[1..].chars() {
                match ch {
                    'a' => state.options.allexport = enable,
                    'e' => state.options.errexit = enable,
                    'f' => state.options.noglob = enable,
                    'u' => state.options.nounset = enable,
                    'v' => state.options.verbose = enable,
                    'x' => state.options.xtrace = enable,
                    'C' => state.options.noclobber = enable,
                    _ => {
                        write_err(state, &format!("set: -{ch}: invalid option\n")).await?;
                        return Ok(BuiltinOutcome::status(2));
                    }
                }
            }
            idx += 1;
            continue;
        }
        state.positional_args = args[idx..].to_vec();
        break;
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_shopt(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut set_mode: Option<bool> = None;
    let mut quiet = false;
    let mut names = Vec::new();
    for a in args {
        match a.as_str() {
            "-s" => set_mode = Some(true),
            "-u" => set_mode = Some(false),
            "-q" => quiet = true,
            "-p" => {}
            _ => names.push(a.as_str()),
        }
    }
    if let Some(val) = set_mode {
        for n in names {
            if !state.options.set_shopt(n, val) {
                write_err(state, &format!("shopt: {n}: invalid shell option name\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        }
        return Ok(BuiltinOutcome::status(0));
    }
    if names.is_empty() {
        for n in ["dotglob", "extglob", "nocaseglob", "nullglob"] {
            let on = state.options.get_shopt(n).unwrap_or(false);
            if !quiet {
                let s = if on { "on" } else { "off" };
                write_out(state, &format!("{n:<16}{s}\n")).await?;
            }
        }
        return Ok(BuiltinOutcome::status(0));
    }
    let mut all_on = true;
    for n in names {
        match state.options.get_shopt(n) {
            Some(on) => {
                if !on {
                    all_on = false;
                }
                if !quiet {
                    let s = if on { "on" } else { "off" };
                    write_out(state, &format!("{n:<16}{s}\n")).await?;
                }
            }
            None => {
                write_err(state, &format!("shopt: {n}: invalid shell option name\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        }
    }
    Ok(BuiltinOutcome::status(if all_on { 0 } else { 1 }))
}

async fn builtin_shift(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let n = match args.first() {
        Some(s) => match s.parse::<usize>() {
            Ok(v) => v,
            Err(_) => {
                write_err(state, &format!("shift: {s}: numeric argument required\n")).await?;
                return Ok(BuiltinOutcome::status(2));
            }
        },
        None => 1,
    };
    if n > state.positional_args.len() {
        return Ok(BuiltinOutcome::status(1));
    }
    state.positional_args.drain(0..n);
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_read(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut raw_mode = false;
    let mut delim = b'\n';
    let mut max_chars: Option<usize> = None;
    let mut fd_num: u32 = 0;
    let mut array_var: Option<String> = None;
    let mut prompt: Option<String> = None;
    let mut names = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-r" => raw_mode = true,
            "-s" => {}
            "-d" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    delim = d.as_bytes().first().copied().unwrap_or(0);
                }
            }
            "-n" | "-N" => {
                i += 1;
                max_chars = args.get(i).and_then(|s| s.parse().ok());
            }
            "-u" => {
                i += 1;
                fd_num = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
            }
            "-a" => {
                i += 1;
                array_var = args.get(i).cloned();
            }
            "-p" => {
                i += 1;
                prompt = args.get(i).cloned();
            }
            "--" => {
                names.extend(args[i + 1..].iter().cloned());
                break;
            }
            _ => names.push(a.clone()),
        }
        i += 1;
    }

    if let Some(p) = prompt {
        write_err(state, &p).await?;
    }

    let Some(fd) = state.fd_table.get(fd_num).cloned() else {
        write_err(state, &format!("read: {fd_num}: invalid file descriptor\n")).await?;
        return Ok(BuiltinOutcome::status(1));
    };

    let mut line_bytes = if let Some(n) = max_chars {
        let mut buf = Vec::new();
        while buf.len() < n {
            let chunk = read_fd_chunk(&fd, n - buf.len()).await?;
            if chunk.is_empty() {
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.is_empty() && n > 0 {
            return Ok(BuiltinOutcome::status(1));
        }
        buf
    } else {
        let mut acc = Vec::new();
        let mut eof = false;
        loop {
            match read_fd_until(&fd, delim, None).await? {
                None => {
                    if acc.is_empty() {
                        eof = true;
                    }
                    break;
                }
                Some(part) => {
                    if !raw_mode && part.ends_with(b"\\") && delim == b'\n' {
                        acc.extend_from_slice(&part[..part.len() - 1]);
                        continue;
                    }
                    acc.extend_from_slice(&part);
                    break;
                }
            }
        }
        if eof {
            // Still clear target variables on EOF just like bash.
            for n in &names {
                let _ = state.set_scalar(n, String::new());
            }
            if names.is_empty() && array_var.is_none() {
                let _ = state.set_scalar("REPLY", String::new());
            }
            return Ok(BuiltinOutcome::status(1));
        }
        acc
    };

    if line_bytes.ends_with(b"\r") && delim == b'\n' {
        // Keep exact bytes unless caller uses standard Unix LF; leave \r untouched for bash parity.
    }
    let _ = &mut line_bytes;

    let raw_str = String::from_utf8_lossy(&line_bytes).into_owned();
    let processed = if raw_mode {
        raw_str
    } else {
        strip_read_backslashes(&raw_str)
    };

    if let Some(arr_name) = array_var {
        let fields = split_ifs_for_read(&processed, &state.ifs(), usize::MAX);
        let mut map = BTreeMap::new();
        for (idx, val) in fields.into_iter().enumerate() {
            map.insert(idx, val);
        }
        state.vars.insert(
            arr_name,
            ShellVar {
                value: VarValue::IndexedArray(map),
                exported: state.options.allexport,
                readonly: false,
                integer: false,
                nameref: false,
            },
        );
        return Ok(BuiltinOutcome::status(0));
    }

    if names.is_empty() {
        let _ = state.set_scalar("REPLY", processed);
    } else {
        let fields = split_ifs_for_read(&processed, &state.ifs(), names.len());
        for (idx, n) in names.iter().enumerate() {
            let val = fields.get(idx).cloned().unwrap_or_default();
            if let Err(e) = state.set_scalar(n, val) {
                write_err(state, &format!("read: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        }
    }
    Ok(BuiltinOutcome::status(0))
}

fn strip_read_backslashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

async fn builtin_test(
    state: &ShellState,
    args: &[String],
    bracket: bool,
) -> Result<BuiltinOutcome, RuntimeError> {
    let inner = if bracket {
        if args.last().map(String::as_str) != Some("]") {
            write_err(state, "[: missing `]'\n").await?;
            return Ok(BuiltinOutcome::status(2));
        }
        &args[..args.len() - 1]
    } else {
        args
    };

    if inner.is_empty() {
        return Ok(BuiltinOutcome::status(1));
    }
    let expr = match brush_parser::test_command::parse(inner) {
        Ok(e) => e,
        Err(e) => {
            write_err(state, &format!("test: {e}\n")).await?;
            return Ok(BuiltinOutcome::status(2));
        }
    };
    match eval_test_expr(state, &expr) {
        Ok(true) => Ok(BuiltinOutcome::status(0)),
        Ok(false) => Ok(BuiltinOutcome::status(1)),
        Err(e) => {
            write_err(state, &format!("test: {e}\n")).await?;
            Ok(BuiltinOutcome::status(2))
        }
    }
}

async fn builtin_which(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let path_env = state.get_var("PATH").unwrap_or_default();
    let proc_info = state.proc_info();
    let mut status = 0;
    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        if let Some(p) = state
            .registry
            .which_path(&state.vfs, &proc_info, &state.cwd, &path_env, arg)
        {
            write_out(state, &format!("{p}\n")).await?;
        } else if is_builtin(arg) {
            write_out(state, &format!("{arg}: shell built-in command\n")).await?;
        } else {
            status = 1;
        }
    }
    Ok(BuiltinOutcome::status(status))
}

async fn builtin_type(
    state: &mut ShellState,
    args: &[String],
    allow_functions: bool,
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut type_only = false;
    let mut path_only = false;
    let mut names = Vec::new();
    for a in args {
        match a.as_str() {
            "-t" => type_only = true,
            "-p" | "-P" => path_only = true,
            "-a" | "-f" => {}
            _ => names.push(a.as_str()),
        }
    }
    let path_env = state.get_var("PATH").unwrap_or_default();
    let proc_info = state.proc_info();
    let mut status = 0;
    for name in names {
        if !path_only && state.aliases.contains_key(name) {
            let line = if type_only {
                "alias\n".to_owned()
            } else {
                format!(
                    "{name} is aliased to `{}'\n",
                    state.aliases.get(name).map(String::as_str).unwrap_or("")
                )
            };
            write_out(state, &line).await?;
        } else if !path_only && allow_functions && state.functions.contains_key(name) {
            let line = if type_only {
                "function\n".to_owned()
            } else {
                format!("{name} is a function\n")
            };
            write_out(state, &line).await?;
        } else if !path_only && is_builtin(name) {
            let line = if type_only {
                "builtin\n".to_owned()
            } else {
                format!("{name} is a shell builtin\n")
            };
            write_out(state, &line).await?;
        } else if let Some(p) = state
            .registry
            .which_path(&state.vfs, &proc_info, &state.cwd, &path_env, name)
        {
            let line = if type_only {
                "file\n".to_owned()
            } else if path_only {
                format!("{p}\n")
            } else {
                format!("{name} is {p}\n")
            };
            write_out(state, &line).await?;
        } else {
            if !type_only && !path_only {
                write_err(state, &format!("type: {name}: not found\n")).await?;
            }
            status = 1;
        }
    }
    Ok(BuiltinOutcome::status(status))
}

async fn builtin_command(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut opt_v = false;
    let mut opt_cap_v = false;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-v" => opt_v = true,
            "-V" => opt_cap_v = true,
            "-p" => {}
            "--" => {
                idx += 1;
                break;
            }
            _ => break,
        }
        idx += 1;
    }
    let Some(cmd) = args.get(idx).cloned() else {
        return Ok(BuiltinOutcome::status(0));
    };
    if opt_v || opt_cap_v {
        let mut fake = Vec::new();
        if opt_v {
            fake.push("-p".to_owned());
        }
        fake.push(cmd);
        return builtin_type(state, &fake, true).await;
    }
    let cmd_args = args[idx + 1..].to_vec();
    let (code, flow) = invoke_command_name(state, &cmd, &cmd_args, false).await?;
    Ok(BuiltinOutcome::with_flow(code, flow))
}

async fn builtin_umask(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut symbolic = false;
    let mut val_arg: Option<&str> = None;
    for a in args {
        if a == "-S" {
            symbolic = true;
        } else if a != "-p" {
            val_arg = Some(a.as_str());
        }
    }
    if let Some(raw) = val_arg {
        let Ok(mode) = u32::from_str_radix(raw, 8) else {
            write_err(state, &format!("umask: {raw}: octal number out of range\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        };
        state.umask = mode & 0o777;
        state.proc_table.update_process(
            state.current_pid,
            state.uid,
            state.gid,
            state.umask,
            &state.cwd,
            &state.fd_table,
        );
        return Ok(BuiltinOutcome::status(0));
    }
    if symbolic {
        let p = (!state.umask) & 0o777;
        let fmt_tri = |bits: u32| {
            let mut s = String::new();
            if bits & 4 != 0 {
                s.push('r');
            }
            if bits & 2 != 0 {
                s.push('w');
            }
            if bits & 1 != 0 {
                s.push('x');
            }
            s
        };
        write_out(
            state,
            &format!(
                "u={},g={},o={}\n",
                fmt_tri((p >> 6) & 7),
                fmt_tri((p >> 3) & 7),
                fmt_tri(p & 7)
            ),
        )
        .await?;
    } else {
        write_out(state, &format!("{:04o}\n", state.umask)).await?;
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_alias(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() {
        for (k, v) in &state.aliases {
            write_out(state, &format!("alias {k}={}\n", shell_quote(v))).await?;
        }
        return Ok(BuiltinOutcome::status(0));
    }
    let mut status = 0;
    for a in args {
        if let Some((k, v)) = a.split_once('=') {
            state.aliases.insert(k.to_owned(), v.to_owned());
        } else if let Some(v) = state.aliases.get(a) {
            write_out(state, &format!("alias {a}={}\n", shell_quote(v))).await?;
        } else {
            write_err(state, &format!("alias: {a}: not found\n")).await?;
            status = 1;
        }
    }
    Ok(BuiltinOutcome::status(status))
}

async fn builtin_unalias(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.iter().any(|a| a == "-a") {
        state.aliases.clear();
        return Ok(BuiltinOutcome::status(0));
    }
    let mut status = 0;
    for a in args {
        if state.aliases.remove(a).is_none() {
            write_err(state, &format!("unalias: {a}: not found\n")).await?;
            status = 1;
        }
    }
    Ok(BuiltinOutcome::status(status))
}

async fn builtin_source(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let Some(target) = args.first() else {
        write_err(state, "source: filename argument required\n").await?;
        return Ok(BuiltinOutcome::status(2));
    };
    let proc_info = state.proc_info();
    let vfs_path = if target.contains('/') {
        resolve_vfs_path(&state.cwd, target).ok()
    } else {
        let cwd_cand = resolve_vfs_path(&state.cwd, target).ok();
        if let Some(p) = cwd_cand
            && state.vfs.stat_with_ctx(&proc_info, &p, true).is_ok()
        {
            Some(p)
        } else {
            let path_env = state.get_var("PATH").unwrap_or_default();
            path_env.split(':').find_map(|dir| {
                let d = resolve_vfs_path(&state.cwd, dir).ok()?;
                let c = d.join(target).ok()?;
                state.vfs.stat_with_ctx(&proc_info, &c, true).ok()?;
                Some(c)
            })
        }
    };

    let Some(path) = vfs_path else {
        write_err(state, &format!("{target}: No such file or directory\n")).await?;
        return Ok(BuiltinOutcome::status(1));
    };
    let Some(contents) = read_vfs_text(&state.vfs, &proc_info, path.as_str()) else {
        write_err(state, &format!("{target}: cannot read file\n")).await?;
        return Ok(BuiltinOutcome::status(1));
    };

    let saved_args = if args.len() > 1 {
        let prev = state.positional_args.clone();
        state.positional_args = args[1..].to_vec();
        Some(prev)
    } else {
        None
    };

    let (code, flow) = crate::shell::eval::eval_script_with_flow(state, &contents).await?;
    if let Some(prev) = saved_args {
        state.positional_args = prev;
    }
    Ok(BuiltinOutcome::with_flow(code, flow))
}

async fn builtin_eval(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let rest = if args.first().map(String::as_str) == Some("--") {
        &args[1..]
    } else {
        args
    };
    let joined = rest.join(" ");
    if joined.trim().is_empty() {
        return Ok(BuiltinOutcome::status(0));
    }
    let (code, flow) = crate::shell::eval::eval_script_with_flow(state, &joined).await?;
    Ok(BuiltinOutcome::with_flow(code, flow))
}

async fn builtin_exec(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() {
        // Redirections were already applied persistently by the simple-command handler when `exec`
        // has no command arguments.
        return Ok(BuiltinOutcome::status(0));
    }
    let cmd = &args[0];
    let cmd_args = &args[1..];
    let (code, _) = invoke_command_name(state, cmd, cmd_args, true).await?;
    Ok(BuiltinOutcome::with_flow(code, ControlFlow::Exit(code)))
}

async fn builtin_trap(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() || args.first().map(String::as_str) == Some("-p") {
        for (sig, cmd) in &state.traps {
            write_out(
                state,
                &format!("trap -- {} {}\n", shell_quote(cmd), sig.display_name()),
            )
            .await?;
        }
        return Ok(BuiltinOutcome::status(0));
    }
    if args.first().map(String::as_str) == Some("-l") {
        write_out(
            state,
            "1) SIGHUP\t2) SIGINT\t3) SIGQUIT\t9) SIGKILL\t15) SIGTERM\n",
        )
        .await?;
        return Ok(BuiltinOutcome::status(0));
    }
    let mut idx = 0;
    if args.get(idx).map(String::as_str) == Some("--") {
        idx += 1;
    }
    let Some(first) = args.get(idx) else {
        return Ok(BuiltinOutcome::status(0));
    };
    let (action, sig_specs) = if TrapSignal::parse(first).is_some() && args.len() == idx + 1 {
        (None, &args[idx..])
    } else {
        let act = if first == "-" {
            None
        } else {
            Some(first.clone())
        };
        (act, &args[idx + 1..])
    };
    for spec in sig_specs {
        let Some(sig) = TrapSignal::parse(spec) else {
            write_err(
                state,
                &format!("trap: {spec}: invalid signal specification\n"),
            )
            .await?;
            return Ok(BuiltinOutcome::status(2));
        };
        match &action {
            Some(cmd) => {
                state.traps.insert(sig, cmd.clone());
            }
            None => {
                state.traps.remove(&sig);
            }
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_wait(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() {
        let code = state.proc_table.wait_bg(None).await;
        return Ok(BuiltinOutcome::status(code));
    }
    let mut last = 0;
    for a in args {
        let pid_str = a.strip_prefix('%').unwrap_or(a);
        if let Ok(pid) = pid_str.parse::<u32>() {
            last = state.proc_table.wait_bg(Some(pid)).await;
        } else {
            write_err(
                state,
                &format!("wait: `{a}': not a pid or valid job spec\n"),
            )
            .await?;
            return Ok(BuiltinOutcome::status(2));
        }
    }
    Ok(BuiltinOutcome::status(last))
}

async fn builtin_jobs(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let pids_only = args.iter().any(|a| a == "-p");
    let show_pids = args.iter().any(|a| a == "-l");
    for job in state.proc_table.list_bg_jobs() {
        if pids_only {
            write_out(state, &format!("{}\n", job.pid)).await?;
        } else if show_pids {
            let status_str = match job.state {
                crate::proc::BgJobState::Running => "Running".to_owned(),
                crate::proc::BgJobState::Done(c) => format!("Done({c})"),
            };
            write_out(
                state,
                &format!(
                    "[{}]  {} {:<24} {}\n",
                    job.job_id, job.pid, status_str, job.cmdline
                ),
            )
            .await?;
        } else {
            let status_str = match job.state {
                crate::proc::BgJobState::Running => "Running".to_owned(),
                crate::proc::BgJobState::Done(c) => format!("Done({c})"),
            };
            write_out(
                state,
                &format!("[{}]  {:<24} {}\n", job.job_id, status_str, job.cmdline),
            )
            .await?;
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_let(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.is_empty() {
        return Ok(BuiltinOutcome::status(1));
    }
    let mut last_val = 0i64;
    for a in args {
        let parsed = match brush_parser::arithmetic::parse(a) {
            Ok(e) => e,
            Err(e) => {
                write_err(state, &format!("let: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        };
        match eval_arith_expr(state, &parsed) {
            Ok(v) => last_val = v,
            Err(e) => {
                write_err(state, &format!("let: {e}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        }
    }
    Ok(BuiltinOutcome::status(if last_val == 0 { 1 } else { 0 }))
}

async fn builtin_getopts(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if args.len() < 2 {
        write_err(state, "getopts: usage: getopts optstring name [arg ...]\n").await?;
        return Ok(BuiltinOutcome::status(2));
    }
    let optstring = &args[0];
    let varname = &args[1];
    let target_args: Vec<String> = if args.len() > 2 {
        args[2..].to_vec()
    } else {
        state.positional_args.clone()
    };

    let idx = state.getopts_ind.saturating_sub(1);
    let Some(cur) = target_args.get(idx) else {
        let _ = state.set_scalar(varname, "?".to_owned());
        return Ok(BuiltinOutcome::status(1));
    };
    if !cur.starts_with('-') || cur == "-" || cur == "--" {
        if cur == "--" {
            state.set_optind_from_getopts(state.getopts_ind + 1);
            state.getopts_sub_ind = 0;
        }
        let _ = state.set_scalar(varname, "?".to_owned());
        return Ok(BuiltinOutcome::status(1));
    }

    let chars: Vec<char> = cur[1..].chars().collect();
    let sub = state.getopts_sub_ind;
    let Some(&opt_ch) = chars.get(sub) else {
        state.getopts_sub_ind = 0;
        state.set_optind_from_getopts(state.getopts_ind + 1);
        return Box::pin(builtin_getopts(state, args)).await;
    };

    let silent = optstring.starts_with(':');
    let opt_search_str = optstring.strip_prefix(':').unwrap_or(optstring);
    let found_pos = if opt_ch == ':' {
        None
    } else {
        opt_search_str.find(opt_ch)
    };
    if let Some(pos) = found_pos {
        let needs_arg = opt_search_str.as_bytes().get(pos + 1) == Some(&b':');
        if needs_arg {
            let rest: String = chars[sub + 1..].iter().collect();
            if !rest.is_empty() {
                let _ = state.set_scalar("OPTARG", rest);
                state.getopts_sub_ind = 0;
                state.set_optind_from_getopts(state.getopts_ind + 1);
            } else if let Some(next_val) = target_args.get(idx + 1) {
                let _ = state.set_scalar("OPTARG", next_val.clone());
                state.getopts_sub_ind = 0;
                state.set_optind_from_getopts(state.getopts_ind + 2);
            } else {
                state.getopts_sub_ind = 0;
                state.set_optind_from_getopts(state.getopts_ind + 1);
                if silent {
                    let _ = state.set_scalar("OPTARG", opt_ch.to_string());
                    let _ = state.set_scalar(varname, ":".to_owned());
                } else {
                    let _ = state.set_scalar(varname, "?".to_owned());
                    write_err(state, &format!("option requires an argument -- {opt_ch}\n")).await?;
                }
                return Ok(BuiltinOutcome::status(0));
            }
        } else {
            let _ = state.unset_var("OPTARG");
            if sub + 1 < chars.len() {
                state.getopts_sub_ind += 1;
                state.set_optind_from_getopts(state.getopts_ind);
            } else {
                state.getopts_sub_ind = 0;
                state.set_optind_from_getopts(state.getopts_ind + 1);
            }
        }
        let _ = state.set_scalar(varname, opt_ch.to_string());
        Ok(BuiltinOutcome::status(0))
    } else {
        if sub + 1 < chars.len() {
            state.getopts_sub_ind += 1;
            state.set_optind_from_getopts(state.getopts_ind);
        } else {
            state.getopts_sub_ind = 0;
            state.set_optind_from_getopts(state.getopts_ind + 1);
        }
        let _ = state.set_scalar(varname, "?".to_owned());
        if silent {
            let _ = state.set_scalar("OPTARG", opt_ch.to_string());
        } else {
            write_err(state, &format!("illegal option -- {opt_ch}\n")).await?;
        }
        Ok(BuiltinOutcome::status(0))
    }
}

// --- Virtual Linux identity, privilege & telemetry commands ---

struct PasswdEntry {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

fn parse_passwd(state: &ShellState) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    if let Some(content) = read_vfs_text(&state.vfs, &state.proc_info(), "/etc/passwd") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 7
                && let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>())
            {
                entries.push(PasswdEntry {
                    name: parts[0].to_owned(),
                    uid,
                    gid,
                    home: parts[5].to_owned(),
                    shell: parts[6].to_owned(),
                });
            }
        }
    }
    if entries.is_empty() {
        entries.push(PasswdEntry {
            name: "root".to_owned(),
            uid: 0,
            gid: 0,
            home: "/root".to_owned(),
            shell: "/bin/bash".to_owned(),
        });
    }
    entries
}

struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn parse_groups(state: &ShellState) -> Vec<GroupEntry> {
    let mut entries = Vec::new();
    if let Some(content) = read_vfs_text(&state.vfs, &state.proc_info(), "/etc/group") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4
                && let Ok(gid) = parts[2].parse::<u32>()
            {
                let members = parts[3]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                entries.push(GroupEntry {
                    name: parts[0].to_owned(),
                    gid,
                    members,
                });
            }
        }
    }
    if entries.is_empty() {
        entries.push(GroupEntry {
            name: "root".to_owned(),
            gid: 0,
            members: Vec::new(),
        });
    }
    entries
}

async fn builtin_sudo(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut target_user = "root".to_owned();
    let mut login_shell = false;
    let mut shell_mode = false;
    let mut set_home = false;
    let mut list_mode = false;
    let mut idx = 0;

    while idx < args.len() {
        let a = &args[idx];
        match a.as_str() {
            "-u" => {
                idx += 1;
                if let Some(u) = args.get(idx) {
                    target_user = u.clone();
                } else {
                    write_err(state, "sudo: option requires an argument -- 'u'\n").await?;
                    return Ok(BuiltinOutcome::status(1));
                }
            }
            "-g" => {
                idx += 1;
            }
            "-s" => shell_mode = true,
            "-i" => {
                login_shell = true;
                set_home = true;
            }
            "-H" => set_home = true,
            "-E" | "-n" | "-k" | "-K" => {}
            "-l" => list_mode = true,
            "--" => {
                idx += 1;
                break;
            }
            _ if a.starts_with('-') => {}
            _ => break,
        }
        idx += 1;
    }

    if list_mode {
        let uname = resolve_username(state, state.uid);
        write_out(
            state,
            &format!("User {uname} may run the following commands on potemkin:\n    (ALL : ALL) NOPASSWD: ALL\n"),
        )
        .await?;
        return Ok(BuiltinOutcome::status(0));
    }

    let passwd = parse_passwd(state);
    let target = passwd.iter().find(|p| p.name == target_user).or_else(|| {
        target_user
            .parse::<u32>()
            .ok()
            .and_then(|id| passwd.iter().find(|p| p.uid == id))
    });

    let (target_uid, target_gid, target_name, target_home, target_shell) = match target {
        Some(p) => (
            p.uid,
            p.gid,
            p.name.clone(),
            p.home.clone(),
            p.shell.clone(),
        ),
        None if target_user == "root" => (
            0,
            0,
            "root".to_owned(),
            "/root".to_owned(),
            "/bin/bash".to_owned(),
        ),
        None => {
            write_err(state, &format!("sudo: unknown user {target_user}\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        }
    };

    let cmd_slice = &args[idx..];
    if cmd_slice.is_empty() && !shell_mode && !login_shell {
        write_err(
            state,
            "usage: sudo [-HiEsnl] [-u user] [command [arg ...]]\n",
        )
        .await?;
        return Ok(BuiltinOutcome::status(1));
    }

    let prev_uid = state.uid;
    let prev_gid = state.gid;
    let prev_user = resolve_username(state, prev_uid);

    let mut child = state.fork_subshell("sudo")?;
    let child_pid = child.current_pid;
    let child_guard = VirtualProcessGuard::new(Arc::clone(&child.proc_table), child_pid);
    child.uid = target_uid;
    child.gid = target_gid;
    let _ = child.set_scalar("SUDO_USER", prev_user);
    let _ = child.set_scalar("SUDO_UID", prev_uid.to_string());
    let _ = child.set_scalar("SUDO_GID", prev_gid.to_string());
    let _ = child.set_scalar("USER", target_name.clone());
    let _ = child.set_scalar("LOGNAME", target_name);
    if set_home {
        let _ = child.set_scalar("HOME", target_home.clone());
        if login_shell && let Ok(hp) = VfsPath::new(&target_home) {
            let _ = child
                .vfs
                .stat_with_ctx(&child.proc_info(), &hp, true)
                .map(|_| {
                    child.cwd = hp;
                });
        }
    }
    child.proc_table.update_process(
        child_pid,
        child.uid,
        child.gid,
        child.umask,
        &child.cwd,
        &child.fd_table,
    );

    let res = if shell_mode || login_shell {
        let _ = target_shell;
        if cmd_slice.is_empty() {
            let mut input_bytes = Vec::new();
            if let Some(fd) = child.fd_table.get(0).cloned()
                && matches!(fd, VirtualFd::PipeReader(_) | VirtualFd::VfsFile(_))
            {
                let max_bytes = child.limits.max_memory_bytes;
                input_bytes = crate::proc::read_fd_to_end(&fd, max_bytes)
                    .await
                    .unwrap_or_default();
            }
            if input_bytes.is_empty() {
                Ok(0)
            } else {
                let script = String::from_utf8_lossy(&input_bytes).into_owned();
                eval_script_in_state(&mut child, &script).await
            }
        } else {
            let script = cmd_slice.join(" ");
            eval_script_in_state(&mut child, &script).await
        }
    } else {
        let cmd = &cmd_slice[0];
        let cmd_args = &cmd_slice[1..];
        invoke_command_name(&mut child, cmd, cmd_args, true)
            .await
            .map(|(code, _)| code)
    };

    let code = match &res {
        Ok(c) => *c,
        Err(_) => 1,
    };
    child_guard.finish(code);
    Ok(BuiltinOutcome::status(res?))
}

async fn builtin_su(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut login = false;
    let mut target_user = "root".to_owned();
    let mut cmd_str: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-" | "-l" | "--login" => login = true,
            "-c" => {
                i += 1;
                cmd_str = args.get(i).cloned();
            }
            _ if !a.starts_with('-') => target_user = a.clone(),
            _ => {}
        }
        i += 1;
    }

    let mut sudo_args = vec!["-u".to_owned(), target_user];
    if login {
        sudo_args.push("-i".to_owned());
    } else {
        sudo_args.push("-s".to_owned());
    }
    if let Some(c) = cmd_str {
        sudo_args.push(c);
    }
    builtin_sudo(state, &sudo_args).await
}

fn resolve_username(state: &ShellState, uid: u32) -> String {
    parse_passwd(state)
        .into_iter()
        .find(|p| p.uid == uid)
        .map(|p| p.name)
        .unwrap_or_else(|| {
            if uid == 0 {
                "root".to_owned()
            } else {
                uid.to_string()
            }
        })
}

fn resolve_groupname(state: &ShellState, gid: u32) -> String {
    parse_groups(state)
        .into_iter()
        .find(|g| g.gid == gid)
        .map(|g| g.name)
        .unwrap_or_else(|| {
            if gid == 0 {
                "root".to_owned()
            } else {
                gid.to_string()
            }
        })
}

async fn builtin_id(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let mut opt_u = false;
    let mut opt_g = false;
    let mut opt_cap_g = false;
    let mut opt_n = false;
    let mut user_arg: Option<&str> = None;

    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'u' => opt_u = true,
                    'g' => opt_g = true,
                    'G' => opt_cap_g = true,
                    'n' => opt_n = true,
                    'r' => {}
                    _ => {}
                }
            }
        } else {
            user_arg = Some(a.as_str());
        }
    }

    let passwd = parse_passwd(state);
    let groups = parse_groups(state);

    let (uid, gid, uname) = if let Some(u) = user_arg {
        let Some(entry) = passwd.iter().find(|p| p.name == u) else {
            write_err(state, &format!("id: '{u}': no such user\n")).await?;
            return Ok(BuiltinOutcome::status(1));
        };
        (entry.uid, entry.gid, entry.name.clone())
    } else {
        (state.uid, state.gid, resolve_username(state, state.uid))
    };

    let gname = resolve_groupname(state, gid);
    let mut all_groups: Vec<(u32, String)> = vec![(gid, gname.clone())];
    for g in &groups {
        if g.gid != gid && g.members.iter().any(|m| m == &uname) {
            all_groups.push((g.gid, g.name.clone()));
        }
    }

    if opt_u {
        let out = if opt_n { uname } else { uid.to_string() };
        write_out(state, &format!("{out}\n")).await?;
    } else if opt_g {
        let out = if opt_n { gname } else { gid.to_string() };
        write_out(state, &format!("{out}\n")).await?;
    } else if opt_cap_g {
        let items: Vec<String> = all_groups
            .iter()
            .map(|(id, n)| if opt_n { n.clone() } else { id.to_string() })
            .collect();
        write_out(state, &format!("{}\n", items.join(" "))).await?;
    } else {
        let grp_str: Vec<String> = all_groups
            .iter()
            .map(|(id, n)| format!("{id}({n})"))
            .collect();
        write_out(
            state,
            &format!(
                "uid={uid}({uname}) gid={gid}({gname}) groups={}\n",
                grp_str.join(",")
            ),
        )
        .await?;
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_whoami(state: &ShellState) -> Result<BuiltinOutcome, RuntimeError> {
    let uname = resolve_username(state, state.uid);
    write_out(state, &format!("{uname}\n")).await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_groups(
    state: &ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut mod_args = vec!["-Gn".to_owned()];
    mod_args.extend(args.iter().cloned());
    builtin_id(state, &mod_args).await
}

async fn builtin_uname(
    state: &ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut s = false;
    let mut n = false;
    let mut r = false;
    let mut v = false;
    let mut m = false;
    let mut o = false;

    if args.is_empty() {
        s = true;
    } else {
        for a in args {
            if let Some(flags) = a.strip_prefix('-') {
                for ch in flags.chars() {
                    match ch {
                        'a' => {
                            s = true;
                            n = true;
                            r = true;
                            v = true;
                            m = true;
                            o = true;
                        }
                        's' => s = true,
                        'n' => n = true,
                        'r' => r = true,
                        'v' => v = true,
                        'm' | 'p' | 'i' => m = true,
                        'o' => o = true,
                        _ => {}
                    }
                }
            }
        }
    }

    let host = read_hostname(state);
    let mut parts = Vec::new();
    if s {
        parts.push("Linux");
    }
    if n {
        parts.push(&host);
    }
    if r {
        parts.push("6.8.0-potemkin");
    }
    if v {
        parts.push("#1 SMP PREEMPT_DYNAMIC");
    }
    if m {
        parts.push("x86_64");
    }
    if o {
        parts.push("GNU/Linux");
    }
    if parts.is_empty() {
        parts.push("Linux");
    }
    write_out(state, &format!("{}\n", parts.join(" "))).await?;
    Ok(BuiltinOutcome::status(0))
}

fn read_hostname(state: &ShellState) -> String {
    read_vfs_text(&state.vfs, &state.proc_info(), "/etc/hostname")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "potemkin".to_owned())
}

async fn builtin_hostname(
    state: &ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    if let Some(new_name) = args.first()
        && !new_name.starts_with('-')
    {
        if state.uid != 0 {
            write_err(
                state,
                "hostname: you must be root to change the host name\n",
            )
            .await?;
            return Ok(BuiltinOutcome::status(1));
        }
        let path = VfsPath::new("/etc/hostname")?;
        let mut f = state.vfs.open_with_ctx(
            &state.proc_info(),
            &path,
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        )?;
        f.write(format!("{new_name}\n").as_bytes())?;
        return Ok(BuiltinOutcome::status(0));
    }
    write_out(state, &format!("{}\n", read_hostname(state))).await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_nproc(state: &ShellState) -> Result<BuiltinOutcome, RuntimeError> {
    let count = if let Some(t) = state.proc_table.telemetry() {
        use potemkin_vfs::SystemTelemetryProvider as _;
        t.cpu_count().max(1)
    } else if let Some(cpuinfo) = read_vfs_text(&state.vfs, &state.proc_info(), "/proc/cpuinfo") {
        cpuinfo
            .lines()
            .filter(|l| l.starts_with("processor"))
            .count()
            .max(1) as u32
    } else {
        u32::try_from(state.limits.worker_threads.max(1)).unwrap_or(1)
    };
    write_out(state, &format!("{count}\n")).await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_uptime(
    state: &ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let secs = if let Some(t) = state.proc_table.telemetry() {
        use potemkin_vfs::SystemTelemetryProvider as _;
        t.uptime_secs().max(0.0)
    } else if let Some(raw) = read_vfs_text(&state.vfs, &state.proc_info(), "/proc/uptime") {
        raw.split_whitespace()
            .next()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(1.0)
    } else {
        1.0
    };
    let total_secs = secs as u64;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    let days = total_secs / 86400;

    if args.iter().any(|a| a == "-p") {
        if days > 0 {
            write_out(
                state,
                &format!("up {days} days, {hours} hours, {mins} minutes\n"),
            )
            .await?;
        } else if hours > 0 {
            write_out(state, &format!("up {hours} hours, {mins} minutes\n")).await?;
        } else {
            write_out(state, &format!("up {mins} minutes\n")).await?;
        }
        return Ok(BuiltinOutcome::status(0));
    }

    let loadavg = read_vfs_text(&state.vfs, &state.proc_info(), "/proc/loadavg")
        .unwrap_or_else(|| "0.00 0.00 0.00".to_owned());
    let load3: Vec<&str> = loadavg.split_whitespace().take(3).collect();
    let load_str = if load3.len() == 3 {
        load3.join(", ")
    } else {
        "0.00, 0.00, 0.00".to_owned()
    };
    write_out(
        state,
        &format!(" 00:00:00 up {mins} min,  1 user,  load average: {load_str}\n"),
    )
    .await?;
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_ps(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let mut procs = state.proc_table.snapshot_processes();
    if procs.is_empty()
        && let Some(t) = state.proc_table.telemetry()
    {
        use potemkin_vfs::SystemTelemetryProvider as _;
        procs = t.processes();
    }
    let long_fmt = args
        .iter()
        .any(|a| a.contains('e') || a.contains('f') || a.contains('a') || a.contains('u'));

    if long_fmt {
        write_out(state, "UID        PID  PPID  STIME TTY          TIME CMD\n").await?;
        for p in procs {
            let uname = resolve_username(state, p.uid);
            let cmd = if p.cmdline.is_empty() {
                "sh"
            } else {
                &p.cmdline
            };
            write_out(
                state,
                &format!(
                    "{:<8} {:>5} {:>5}  00:00 ?        00:00:00 {}\n",
                    uname, p.pid, p.ppid, cmd
                ),
            )
            .await?;
        }
    } else {
        write_out(state, "  PID TTY          TIME CMD\n").await?;
        for p in procs {
            let cmd = p
                .cmdline
                .split_whitespace()
                .next()
                .and_then(|s| s.rsplit('/').next())
                .unwrap_or("sh");
            write_out(state, &format!("{:>5} ?        00:00:00 {cmd}\n", p.pid)).await?;
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_free(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let (total_bytes, used_bytes) = if let Some(t) = state.proc_table.telemetry() {
        use potemkin_vfs::SystemTelemetryProvider as _;
        t.memory_limits()
    } else if let Some(meminfo) = read_vfs_text(&state.vfs, &state.proc_info(), "/proc/meminfo") {
        let mut total_kb = 262_144u64;
        let mut free_kb = 262_144u64;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(total_kb);
            } else if let Some(rest) = line.strip_prefix("MemFree:") {
                free_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(free_kb);
            }
        }
        (total_kb * 1024, total_kb.saturating_sub(free_kb) * 1024)
    } else {
        (
            state
                .limits
                .max_memory_bytes
                .map(|n| n as u64)
                .unwrap_or(4 * 1024 * 1024 * 1024),
            0,
        )
    };

    let free_bytes = total_bytes.saturating_sub(used_bytes);
    let human = args.iter().any(|a| a == "-h");
    let div = if args.iter().any(|a| a == "-b") {
        1u64
    } else if args.iter().any(|a| a == "-m") {
        1024 * 1024
    } else if args.iter().any(|a| a == "-g") {
        1024 * 1024 * 1024
    } else {
        1024
    };

    let fmt_val = |bytes: u64| -> String {
        if human {
            format_human_bytes(bytes)
        } else {
            (bytes / div).to_string()
        }
    };

    write_out(
        state,
        "               total        used        free      shared  buff/cache   available\n",
    )
    .await?;
    write_out(
        state,
        &format!(
            "Mem:    {:>12}{:>12}{:>12}{:>12}{:>12}{:>12}\n",
            fmt_val(total_bytes),
            fmt_val(used_bytes),
            fmt_val(free_bytes),
            fmt_val(0),
            fmt_val(0),
            fmt_val(free_bytes),
        ),
    )
    .await?;
    write_out(
        state,
        &format!(
            "Swap:   {:>12}{:>12}{:>12}\n",
            fmt_val(0),
            fmt_val(0),
            fmt_val(0)
        ),
    )
    .await?;
    Ok(BuiltinOutcome::status(0))
}

fn format_human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "Ki", "Mi", "Gi", "Ti"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes}B")
    } else {
        format!("{val:.1}{}", UNITS[idx])
    }
}

async fn builtin_df(state: &ShellState, args: &[String]) -> Result<BuiltinOutcome, RuntimeError> {
    let human = args.iter().any(|a| a == "-h");
    let show_type = args.iter().any(|a| a == "-T");
    let mounts = state.vfs.mounts()?;

    if show_type {
        write_out(
            state,
            "Filesystem     Type            1K-blocks      Used Available Use% Mounted on\n",
        )
        .await?;
    } else {
        write_out(
            state,
            "Filesystem     1K-blocks      Used Available Use% Mounted on\n",
        )
        .await?;
    }

    for (mp, st, _ro) in mounts {
        let source = mount_source_name(&mp, &st.fs_type);
        let bsize = st.bsize.max(1);
        let total_bytes = st.blocks.saturating_mul(bsize);
        let avail_bytes = st.bavail.saturating_mul(bsize);
        let free_bytes = st.bfree.saturating_mul(bsize);
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let pct = used_bytes
            .saturating_mul(100)
            .checked_div(total_bytes)
            .unwrap_or(0);

        let (tot_s, used_s, avail_s) = if human {
            (
                format_human_bytes(total_bytes),
                format_human_bytes(used_bytes),
                format_human_bytes(avail_bytes),
            )
        } else {
            (
                (total_bytes / 1024).to_string(),
                (used_bytes / 1024).to_string(),
                (avail_bytes / 1024).to_string(),
            )
        };

        if show_type {
            write_out(
                state,
                &format!(
                    "{:<14} {:<15} {:>9} {:>9} {:>9} {:>3}% {}\n",
                    source, st.fs_type, tot_s, used_s, avail_s, pct, mp
                ),
            )
            .await?;
        } else {
            write_out(
                state,
                &format!(
                    "{:<14} {:>9} {:>9} {:>9} {:>3}% {}\n",
                    source, tot_s, used_s, avail_s, pct, mp
                ),
            )
            .await?;
        }
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_mount(state: &ShellState) -> Result<BuiltinOutcome, RuntimeError> {
    let mounts = state.vfs.mounts()?;
    for (mp, st, ro) in mounts {
        let source = mount_source_name(&mp, &st.fs_type);
        let opts = if ro { "ro,relatime" } else { "rw,relatime" };
        write_out(
            state,
            &format!("{source} on {mp} type {} ({opts})\n", st.fs_type),
        )
        .await?;
    }
    Ok(BuiltinOutcome::status(0))
}

async fn builtin_lsblk(state: &ShellState) -> Result<BuiltinOutcome, RuntimeError> {
    let mounts = state.vfs.mounts()?;
    write_out(state, "NAME MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n").await?;
    let mut idx = 0usize;
    for (mp, st, ro) in mounts {
        let p = mp.as_str();
        if p == "/proc" || p == "/sys" || p == "/dev" {
            continue;
        }
        let dev_name = if p == "/" {
            "vda".to_owned()
        } else {
            idx += 1;
            let suffix = char::from(b'a' + u8::try_from(idx.min(25)).unwrap_or(25));
            format!("vd{suffix}")
        };
        let total_bytes = st.blocks.saturating_mul(st.bsize.max(1));
        let size_str = format_human_bytes(total_bytes);
        let ro_flag = u8::from(ro);
        write_out(
            state,
            &format!(
                "{:<4} 254:{:<3}  0 {:>5}  {ro_flag} disk {mp}\n",
                dev_name, idx, size_str
            ),
        )
        .await?;
    }
    Ok(BuiltinOutcome::status(0))
}

fn mount_source_name(mp: &VfsPath, fs_type: &str) -> String {
    match fs_type {
        "proc" => "proc".to_owned(),
        "sysfs" => "sysfs".to_owned(),
        "devtmpfs" => "devtmpfs".to_owned(),
        "tmpfs" => "tmpfs".to_owned(),
        _ if mp.as_str() == "/" => "potemkin-rootfs".to_owned(),
        _ => "hostfs".to_owned(),
    }
}

async fn builtin_xargs(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut delim: Option<u8> = None;
    let mut max_args: Option<usize> = None;
    let mut replace_str: Option<String> = None;
    let mut no_run_if_empty = false;
    let mut trace = false;
    let mut eof_str: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a == "--null" {
            delim = Some(0);
            i += 1;
            continue;
        }
        if a == "--no-run-if-empty" {
            no_run_if_empty = true;
            i += 1;
            continue;
        }
        if a == "--verbose" {
            trace = true;
            i += 1;
            continue;
        }
        if a == "--replace" {
            replace_str = Some("{}".to_owned());
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--replace=") {
            replace_str = Some(val.to_owned());
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--delimiter=") {
            let Some(b) = parse_xargs_delim(val) else {
                write_err(state, &format!("xargs: invalid delimiter: {val}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            };
            delim = Some(b);
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--max-args=") {
            let Ok(n) = val.parse::<usize>() else {
                write_err(state, &format!("xargs: invalid number for -n: {val}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            };
            if n == 0 {
                write_err(state, "xargs: value for -n must be >= 1\n").await?;
                return Ok(BuiltinOutcome::status(1));
            }
            max_args = Some(n);
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("--eof=") {
            eof_str = Some(val.to_owned());
            i += 1;
            continue;
        }
        if a.starts_with("--max-procs=") || a == "--exit" {
            i += 1;
            continue;
        }
        if let Some(short) = a.strip_prefix('-')
            && !short.is_empty()
        {
            let chars: Vec<char> = short.chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    '0' => delim = Some(0),
                    'r' => no_run_if_empty = true,
                    't' => trace = true,
                    'x' | 'p' => {}
                    'd' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            let Some(next) = args.get(i) else {
                                write_err(state, "xargs: option requires an argument -- 'd'\n")
                                    .await?;
                                return Ok(BuiltinOutcome::status(1));
                            };
                            next.as_str()
                        } else {
                            rest.as_str()
                        };
                        let Some(b) = parse_xargs_delim(val) else {
                            write_err(state, &format!("xargs: invalid delimiter: {val}\n")).await?;
                            return Ok(BuiltinOutcome::status(1));
                        };
                        delim = Some(b);
                        break;
                    }
                    'n' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            let Some(next) = args.get(i) else {
                                write_err(state, "xargs: option requires an argument -- 'n'\n")
                                    .await?;
                                return Ok(BuiltinOutcome::status(1));
                            };
                            next.as_str()
                        } else {
                            rest.as_str()
                        };
                        let Ok(n) = val.parse::<usize>() else {
                            write_err(state, &format!("xargs: invalid number for -n: {val}\n"))
                                .await?;
                            return Ok(BuiltinOutcome::status(1));
                        };
                        if n == 0 {
                            write_err(state, "xargs: value for -n must be >= 1\n").await?;
                            return Ok(BuiltinOutcome::status(1));
                        }
                        max_args = Some(n);
                        break;
                    }
                    'I' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            let Some(next) = args.get(i) else {
                                write_err(state, "xargs: option requires an argument -- 'I'\n")
                                    .await?;
                                return Ok(BuiltinOutcome::status(1));
                            };
                            next.clone()
                        } else {
                            rest
                        };
                        replace_str = Some(val);
                        break;
                    }
                    'E' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val = if rest.is_empty() {
                            i += 1;
                            let Some(next) = args.get(i) else {
                                write_err(state, "xargs: option requires an argument -- 'E'\n")
                                    .await?;
                                return Ok(BuiltinOutcome::status(1));
                            };
                            next.clone()
                        } else {
                            rest
                        };
                        eof_str = Some(val);
                        break;
                    }
                    'P' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if rest.is_empty() {
                            i += 1;
                            if args.get(i).is_none() {
                                write_err(state, "xargs: option requires an argument -- 'P'\n")
                                    .await?;
                                return Ok(BuiltinOutcome::status(1));
                            }
                        }
                        break;
                    }
                    other => {
                        write_err(state, &format!("xargs: invalid option -- '{other}'\n")).await?;
                        return Ok(BuiltinOutcome::status(1));
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        break;
    }

    let (cmd, template_args) = if i < args.len() {
        (args[i].clone(), args[i + 1..].to_vec())
    } else {
        ("echo".to_owned(), Vec::new())
    };

    let raw_stdin = if let Some(fd) = state.fd_table.get(0).cloned() {
        crate::proc::read_fd_to_end(&fd, state.limits.max_memory_bytes).await?
    } else {
        Vec::new()
    };

    let items = if let Some(d) = delim {
        split_xargs_delimited(&raw_stdin, d)
    } else if replace_str.is_some() {
        split_xargs_lines_for_replace(&raw_stdin)
    } else {
        match split_xargs_whitespace_quoted(&raw_stdin, eof_str.as_deref()) {
            Ok(list) => list,
            Err(msg) => {
                write_err(state, &format!("xargs: {msg}\n")).await?;
                return Ok(BuiltinOutcome::status(1));
            }
        }
    };

    if items.is_empty() && (no_run_if_empty || replace_str.is_some()) {
        return Ok(BuiltinOutcome::status(0));
    }

    let saved_stdin = state.fd_table.get(0).cloned();
    state.fd_table.set(0, VirtualFd::DevNull);

    let mut overall_code = 0i32;

    if items.is_empty() {
        if trace {
            let line = format_xargs_trace(&cmd, &template_args);
            write_err(state, &line).await?;
        }
        let code = run_xargs_batch(state, &cmd, &template_args).await;
        restore_xargs_stdin(state, saved_stdin);
        let mapped = match code? {
            0 => 0,
            126 => 126,
            127 => 127,
            255 => 124,
            c if c > 127 => 125,
            _ => 123,
        };
        return Ok(BuiltinOutcome::status(mapped));
    }

    if let Some(rep) = &replace_str {
        for item in items {
            if state.cancel.is_cancelled() {
                restore_xargs_stdin(state, saved_stdin);
                return Err(RuntimeError::Cancelled);
            }
            tokio::task::yield_now().await;
            let batch: Vec<String> = template_args
                .iter()
                .map(|arg| arg.replace(rep, &item))
                .collect();
            if trace {
                let line = format_xargs_trace(&cmd, &batch);
                write_err(state, &line).await?;
            }
            let code = match run_xargs_batch(state, &cmd, &batch).await {
                Ok(c) => c,
                Err(e) => {
                    restore_xargs_stdin(state, saved_stdin);
                    return Err(e);
                }
            };
            if let Some(stop_code) = classify_xargs_exit(code, &mut overall_code) {
                restore_xargs_stdin(state, saved_stdin);
                return Ok(BuiltinOutcome::status(stop_code));
            }
        }
    } else {
        let batch_size = max_args.unwrap_or(4096).max(1);
        for chunk in items.chunks(batch_size) {
            if state.cancel.is_cancelled() {
                restore_xargs_stdin(state, saved_stdin);
                return Err(RuntimeError::Cancelled);
            }
            tokio::task::yield_now().await;
            let mut batch = Vec::with_capacity(template_args.len() + chunk.len());
            batch.extend(template_args.iter().cloned());
            batch.extend(chunk.iter().cloned());
            if trace {
                let line = format_xargs_trace(&cmd, &batch);
                write_err(state, &line).await?;
            }
            let code = match run_xargs_batch(state, &cmd, &batch).await {
                Ok(c) => c,
                Err(e) => {
                    restore_xargs_stdin(state, saved_stdin);
                    return Err(e);
                }
            };
            if let Some(stop_code) = classify_xargs_exit(code, &mut overall_code) {
                restore_xargs_stdin(state, saved_stdin);
                return Ok(BuiltinOutcome::status(stop_code));
            }
        }
    }

    restore_xargs_stdin(state, saved_stdin);
    Ok(BuiltinOutcome::status(overall_code))
}

fn restore_xargs_stdin(state: &mut ShellState, saved: Option<VirtualFd>) {
    match saved {
        Some(fd) => state.fd_table.set(0, fd),
        None => {
            let _ = state.fd_table.close(0);
        }
    }
}

async fn run_xargs_batch(
    state: &mut ShellState,
    cmd: &str,
    batch_args: &[String],
) -> Result<i32, RuntimeError> {
    if state.cancel.is_cancelled() {
        return Err(RuntimeError::Cancelled);
    }
    let (code, _flow) = invoke_command_name(state, cmd, batch_args, false).await?;
    Ok(code)
}

fn classify_xargs_exit(code: i32, overall: &mut i32) -> Option<i32> {
    match code {
        0 => None,
        126 | 127 => Some(code),
        255 => Some(124),
        c if c > 127 => Some(125),
        _ => {
            *overall = 123;
            None
        }
    }
}

fn format_xargs_trace(cmd: &str, args: &[String]) -> String {
    if args.is_empty() {
        format!("{cmd}\n")
    } else {
        format!("{cmd} {}\n", args.join(" "))
    }
}

fn parse_xargs_delim(raw: &str) -> Option<u8> {
    if raw.is_empty() {
        return None;
    }
    if let Some(esc) = raw.strip_prefix('\\') {
        return match esc {
            "0" => Some(0),
            "n" => Some(b'\n'),
            "r" => Some(b'\r'),
            "t" => Some(b'\t'),
            "\\" => Some(b'\\'),
            "a" => Some(0x07),
            "b" => Some(0x08),
            "f" => Some(0x0c),
            "v" => Some(0x0b),
            _ => {
                if let Some(hex) = esc.strip_prefix('x') {
                    u8::from_str_radix(hex, 16).ok()
                } else {
                    esc.as_bytes().first().copied()
                }
            }
        };
    }
    raw.as_bytes().first().copied()
}

fn split_xargs_delimited(bytes: &[u8], delim: u8) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut parts: Vec<&[u8]> = bytes.split(|&b| b == delim).collect();
    if bytes.ends_with(&[delim]) {
        parts.pop();
    }
    parts
        .into_iter()
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn split_xargs_lines_for_replace(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    let mut at_line_start = true;

    while let Some(c) = chars.next() {
        if at_line_start && (c == ' ' || c == '\t') {
            continue;
        }
        at_line_start = false;
        if c == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
                if next == '\n' {
                    at_line_start = true;
                }
            }
        } else if c == '\n' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            at_line_start = true;
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn split_xargs_whitespace_quoted(
    bytes: &[u8],
    eof_str: Option<&str>,
) -> Result<Vec<String>, &'static str> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    let mut chars = text.chars();

    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' => {
                if let Some(tok) = cur.take() {
                    if eof_str.is_some_and(|e| tok == e) {
                        return Ok(out);
                    }
                    out.push(tok);
                }
            }
            '\'' => {
                let buf = cur.get_or_insert_with(String::new);
                let mut closed = false;
                for nc in chars.by_ref() {
                    if nc == '\'' {
                        closed = true;
                        break;
                    }
                    buf.push(nc);
                }
                if !closed {
                    return Err("unmatched single quote");
                }
            }
            '"' => {
                let buf = cur.get_or_insert_with(String::new);
                let mut closed = false;
                for nc in chars.by_ref() {
                    if nc == '"' {
                        closed = true;
                        break;
                    }
                    buf.push(nc);
                }
                if !closed {
                    return Err("unmatched double quote");
                }
            }
            '\\' => {
                let buf = cur.get_or_insert_with(String::new);
                if let Some(nc) = chars.next() {
                    buf.push(nc);
                }
            }
            other => {
                cur.get_or_insert_with(String::new).push(other);
            }
        }
    }

    if let Some(tok) = cur
        && !eof_str.is_some_and(|e| tok == e)
    {
        out.push(tok);
    }
    Ok(out)
}

async fn builtin_chmod(
    state: &mut ShellState,
    args: &[String],
) -> Result<BuiltinOutcome, RuntimeError> {
    let mut recursive = false;
    let mut verbose = false;
    let mut changes_only = false;
    let mut mode_str: Option<&str> = None;
    let mut paths: Vec<&str> = Vec::new();
    let mut after_dd = false;

    for a in args {
        if !after_dd && a == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && mode_str.is_none() {
            if a == "-R" || a == "--recursive" {
                recursive = true;
                continue;
            }
            if a == "-v" || a == "--verbose" {
                verbose = true;
                continue;
            }
            if a == "-c" || a == "--changes" {
                changes_only = true;
                continue;
            }
        }
        if mode_str.is_none() {
            if !after_dd && a.starts_with('-') && a.len() > 1 && !is_symbolic_mode(a) {
                if a.contains('R') {
                    recursive = true;
                }
                if a.contains('v') {
                    verbose = true;
                }
                if a.contains('c') {
                    changes_only = true;
                }
                continue;
            }
            mode_str = Some(a.as_str());
        } else {
            paths.push(a.as_str());
        }
    }

    let Some(mode_spec) = mode_str else {
        write_err(state, "chmod: missing operand\n").await?;
        return Ok(BuiltinOutcome::status(1));
    };
    if paths.is_empty() {
        write_err(
            state,
            &format!("chmod: missing operand after '{mode_spec}'\n"),
        )
        .await?;
        return Ok(BuiltinOutcome::status(1));
    }

    let proc_info = state.proc_info();
    let mut exit_code = 0;
    let mut reports = Vec::new();
    for raw in paths {
        let path = match resolve_vfs_path(&state.cwd, raw) {
            Ok(p) => p,
            Err(e) => {
                write_err(state, &format!("chmod: {raw}: {e}\n")).await?;
                exit_code = 1;
                continue;
            }
        };
        if let Err(msg) = chmod_path(
            state,
            &proc_info,
            &path,
            mode_spec,
            recursive,
            verbose,
            changes_only,
            &mut reports,
        ) {
            write_err(state, &format!("chmod: {msg}\n")).await?;
            exit_code = 1;
        }
    }
    for line in reports {
        write_out(state, &line).await?;
    }
    Ok(BuiltinOutcome::status(exit_code))
}

fn is_symbolic_mode(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0] == b'-'
        && bytes[1..]
            .iter()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b'X' | b's' | b't'))
}

#[allow(clippy::too_many_arguments)]
fn chmod_path(
    state: &ShellState,
    proc_info: &potemkin_vfs::ProcessContextInfo,
    path: &VfsPath,
    spec: &str,
    recursive: bool,
    verbose: bool,
    changes_only: bool,
    reports: &mut Vec<String>,
) -> Result<(), String> {
    let meta = state
        .vfs
        .stat_with_ctx(proc_info, path, true)
        .map_err(|e| format!("cannot access '{path}': {e}"))?;
    let old_mode = meta.mode & 0o7777;
    let new_mode = apply_chmod_spec(old_mode, spec)?;
    state
        .vfs
        .set_mode_with_ctx(proc_info, path, new_mode)
        .map_err(|e| format!("changing permissions of '{path}': {e}"))?;
    if verbose || (changes_only && new_mode != old_mode) {
        if new_mode != old_mode {
            reports.push(format!("mode of '{path}' changed to {new_mode:04o}\n"));
        } else if verbose {
            reports.push(format!("mode of '{path}' retained as {new_mode:04o}\n"));
        }
    }
    if recursive && meta.file_type == FileType::Dir {
        let entries = state
            .vfs
            .read_dir_with_ctx(proc_info, path)
            .map_err(|e| format!("cannot read directory '{path}': {e}"))?;
        for entry in entries {
            if let Ok(child) = path.join(&entry.name) {
                chmod_path(
                    state,
                    proc_info,
                    &child,
                    spec,
                    true,
                    verbose,
                    changes_only,
                    reports,
                )?;
            }
        }
    }
    Ok(())
}

fn apply_chmod_spec(current: u32, spec: &str) -> Result<u32, String> {
    if !spec.is_empty() && spec.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(spec, 8)
            .map(|m| m & 0o7777)
            .map_err(|_| format!("invalid mode: '{spec}'"));
    }
    let mut mode = current & 0o7777;
    for clause in spec.split(',') {
        if clause.is_empty() {
            return Err(format!("invalid mode: '{spec}'"));
        }
        let mut chars = clause.chars().peekable();
        let mut who = 0u32;
        while let Some(&c) = chars.peek() {
            match c {
                'u' => {
                    who |= 0o700;
                    chars.next();
                }
                'g' => {
                    who |= 0o070;
                    chars.next();
                }
                'o' => {
                    who |= 0o007;
                    chars.next();
                }
                'a' => {
                    who |= 0o777;
                    chars.next();
                }
                _ => break,
            }
        }
        if who == 0 {
            who = 0o777;
        }
        let mut applied_any = false;
        while let Some(op) = chars.next() {
            if !matches!(op, '+' | '-' | '=') {
                return Err(format!("invalid mode: '{spec}'"));
            }
            let mut perms = 0u32;
            while let Some(&pc) = chars.peek() {
                match pc {
                    'r' => {
                        perms |= 0o444;
                        chars.next();
                    }
                    'w' => {
                        perms |= 0o222;
                        chars.next();
                    }
                    'x' => {
                        perms |= 0o111;
                        chars.next();
                    }
                    'X' => {
                        if (current & 0o111) != 0 {
                            perms |= 0o111;
                        }
                        chars.next();
                    }
                    's' => {
                        if (who & 0o700) != 0 {
                            perms |= 0o4000;
                        }
                        if (who & 0o070) != 0 {
                            perms |= 0o2000;
                        }
                        chars.next();
                    }
                    't' => {
                        perms |= 0o1000;
                        chars.next();
                    }
                    _ => break,
                }
            }
            let masked = perms & (who | 0o7000);
            match op {
                '+' => mode |= masked,
                '-' => mode &= !masked,
                '=' => mode = (mode & !who) | masked,
                _ => {}
            }
            applied_any = true;
        }
        if !applied_any {
            return Err(format!("invalid mode: '{spec}'"));
        }
    }
    Ok(mode)
}

/// Register a virtual `chmod` [`crate::CommandProvider`] in `registry` so Wasm guests (such as
/// `bash.wasm`) can update real `VirtualRoot` permission bits even though WASI p1 lacks `chmod`.
pub fn register_chmod_command(registry: &crate::CommandRegistry) {
    registry.register_provider(Arc::new(ChmodCommandProvider));
}

struct ChmodCommandProvider;

#[async_trait::async_trait]
impl crate::CommandProvider for ChmodCommandProvider {
    fn name(&self) -> &str {
        "chmod"
    }

    async fn execute(&self, ctx: crate::ProcessContext) -> Result<crate::ExitStatus, RuntimeError> {
        let mut recursive = false;
        let mut verbose = false;
        let mut changes_only = false;
        let mut mode_str: Option<&str> = None;
        let mut paths: Vec<&str> = Vec::new();
        let mut after_dd = false;

        for a in &ctx.args {
            if !after_dd && a == "--" {
                after_dd = true;
                continue;
            }
            if !after_dd && mode_str.is_none() {
                if a == "-R" || a == "--recursive" {
                    recursive = true;
                    continue;
                }
                if a == "-v" || a == "--verbose" {
                    verbose = true;
                    continue;
                }
                if a == "-c" || a == "--changes" {
                    changes_only = true;
                    continue;
                }
            }
            if mode_str.is_none() {
                if !after_dd && a.starts_with('-') && a.len() > 1 && !is_symbolic_mode(a) {
                    if a.contains('R') {
                        recursive = true;
                    }
                    if a.contains('v') {
                        verbose = true;
                    }
                    if a.contains('c') {
                        changes_only = true;
                    }
                    continue;
                }
                mode_str = Some(a.as_str());
            } else {
                paths.push(a.as_str());
            }
        }

        let Some(mode_spec) = mode_str else {
            if let Some(fd) = ctx.fd_table.get(2) {
                let _ = write_fd_all(fd, b"chmod: missing operand\n").await;
            }
            return Ok(crate::ExitStatus(1));
        };
        if paths.is_empty() {
            if let Some(fd) = ctx.fd_table.get(2) {
                let msg = format!("chmod: missing operand after '{mode_spec}'\n");
                let _ = write_fd_all(fd, msg.as_bytes()).await;
            }
            return Ok(crate::ExitStatus(1));
        }

        let proc_info = potemkin_vfs::ProcessContextInfo {
            pid: ctx.pid,
            uid: ctx.uid,
            gid: ctx.gid,
            umask: ctx.umask,
            cwd: ctx.cwd.clone(),
            open_fds: Vec::new(),
        };
        let mut exit_code = 0;
        let mut reports = Vec::new();
        for raw in paths {
            let path = match resolve_vfs_path(&ctx.cwd, raw) {
                Ok(p) => p,
                Err(e) => {
                    if let Some(fd) = ctx.fd_table.get(2) {
                        let _ = write_fd_all(fd, format!("chmod: {raw}: {e}\n").as_bytes()).await;
                    }
                    exit_code = 1;
                    continue;
                }
            };
            if let Err(msg) = chmod_path_vfs(
                &ctx.vfs,
                &proc_info,
                &path,
                mode_spec,
                recursive,
                verbose,
                changes_only,
                &mut reports,
            ) {
                if let Some(fd) = ctx.fd_table.get(2) {
                    let _ = write_fd_all(fd, format!("chmod: {msg}\n").as_bytes()).await;
                }
                exit_code = 1;
            }
        }
        if let Some(fd) = ctx.fd_table.get(1) {
            for line in reports {
                let _ = write_fd_all(fd, line.as_bytes()).await;
            }
        }
        Ok(crate::ExitStatus(exit_code))
    }
}

#[allow(clippy::too_many_arguments)]
fn chmod_path_vfs(
    vfs: &potemkin_vfs::VirtualRoot,
    proc_info: &potemkin_vfs::ProcessContextInfo,
    path: &VfsPath,
    spec: &str,
    recursive: bool,
    verbose: bool,
    changes_only: bool,
    reports: &mut Vec<String>,
) -> Result<(), String> {
    let meta = vfs
        .stat_with_ctx(proc_info, path, true)
        .map_err(|e| format!("cannot access '{path}': {e}"))?;
    let old_mode = meta.mode & 0o7777;
    let new_mode = apply_chmod_spec(old_mode, spec)?;
    vfs.set_mode_with_ctx(proc_info, path, new_mode)
        .map_err(|e| format!("changing permissions of '{path}': {e}"))?;
    if verbose || (changes_only && new_mode != old_mode) {
        if new_mode != old_mode {
            reports.push(format!("mode of '{path}' changed to {new_mode:04o}\n"));
        } else if verbose {
            reports.push(format!("mode of '{path}' retained as {new_mode:04o}\n"));
        }
    }
    if recursive && meta.file_type == FileType::Dir {
        let entries = vfs
            .read_dir_with_ctx(proc_info, path)
            .map_err(|e| format!("cannot read directory '{path}': {e}"))?;
        for entry in entries {
            if let Ok(child) = path.join(&entry.name) {
                chmod_path_vfs(
                    vfs,
                    proc_info,
                    &child,
                    spec,
                    true,
                    verbose,
                    changes_only,
                    reports,
                )?;
            }
        }
    }
    Ok(())
}
