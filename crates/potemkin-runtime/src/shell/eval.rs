use std::collections::BTreeMap;
use std::future::Future;
use std::io::BufReader;
use std::pin::Pin;
use std::sync::Arc;

use brush_parser::ast::{
    self, AndOr, Assignment, AssignmentName, AssignmentValue, CaseItemPostAction, Command,
    CommandPrefixOrSuffixItem, CompoundCommand, CompoundList, ExtendedTestExpr, IoFileRedirectKind,
    IoFileRedirectTarget, IoRedirect, Pipeline, ProcessSubstitutionKind, RedirectList,
    SeparatorOperator, SimpleCommand,
};
use brush_parser::{Parser, ParserOptions};
use potemkin_vfs::{FileType, OpenFlags};

use crate::proc::{
    VirtualFd, VirtualProcessGuard, bounded_pipe, materialize_bytes_fd, open_redirect_target,
    write_fd_all,
};
use crate::registry::{CommandResolveError, ResolvedCommand};
use crate::shell::arith::eval_arith_expr;
use crate::shell::builtins::{is_special_builtin, try_exec_builtin};
use crate::shell::expand::{
    expand_arith_text, expand_assignment_scalar, expand_heredoc, expand_word_to_fields,
    expand_word_to_pattern, expand_word_to_string,
};
use crate::shell::glob::{PatChar, match_pattern};
use crate::shell::state::{
    ControlFlow, ShellState, ShellVar, TrapSignal, VarValue, resolve_vfs_path,
};
use crate::shell::test_eval::{
    eval_binary_predicate_strs, eval_regex_match_captures, eval_unary_predicate,
};
use crate::{RuntimeError, RuntimeEvent};

type EvalFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(i32, ControlFlow), RuntimeError>> + Send + 'a>>;

fn parser_options(state: &ShellState) -> ParserOptions {
    ParserOptions {
        enable_extended_globbing: state.options.extglob,
        posix_mode: state.options.posix,
        sh_mode: false,
        tilde_expansion_at_word_start: true,
        tilde_expansion_after_colon: false,
        ..ParserOptions::default()
    }
}

async fn write_stderr_line(state: &ShellState, msg: &str) {
    if let Some(fd) = state.fd_table.get(2) {
        let _ = write_fd_all(fd, format!("{msg}\n").as_bytes()).await;
    }
}

/// Parse and execute a shell script against an active [`ShellState`].
pub fn eval_script_in_state<'a>(
    state: &'a mut ShellState,
    script: &'a str,
) -> Pin<Box<dyn Future<Output = Result<i32, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let (code, _) = eval_script_with_flow(state, script).await?;
        Ok(code)
    })
}

/// Parse and execute a shell script, returning both exit status and any propagating [`ControlFlow`].
pub fn eval_script_with_flow<'a>(state: &'a mut ShellState, script: &'a str) -> EvalFuture<'a> {
    Box::pin(async move {
        if state.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        let opts = parser_options(state);
        let reader = BufReader::new(script.as_bytes());
        let mut parser = Parser::new(reader, &opts);
        let program = match parser.parse_program() {
            Ok(prog) => prog,
            Err(err) => {
                write_stderr_line(state, &format!("potemkin: syntax error: {err}")).await;
                state.last_status = 2;
                return Ok((2, ControlFlow::None));
            }
        };

        let mut last_code = state.last_status;
        let mut last_flow = ControlFlow::None;
        for cmd_list in &program.complete_commands {
            let (code, flow) = eval_compound_list(state, cmd_list).await?;
            last_code = code;
            state.last_status = code;
            match flow {
                ControlFlow::None => {}
                ControlFlow::Exit(c) => {
                    last_code = c;
                    state.last_status = c;
                    last_flow = ControlFlow::Exit(c);
                    break;
                }
                ControlFlow::Return(c) => {
                    last_code = c;
                    state.last_status = c;
                    last_flow = ControlFlow::Return(c);
                    break;
                }
                other @ (ControlFlow::Break(_) | ControlFlow::Continue(_)) => {
                    last_flow = other;
                    break;
                }
            }
        }
        Ok((last_code, last_flow))
    })
}

/// Run the `EXIT` trap if registered (used at top-level session exit).
pub async fn run_exit_trap(state: &mut ShellState) -> Result<(), RuntimeError> {
    if state.in_trap {
        return Ok(());
    }
    if let Some(trap_cmd) = state.traps.remove(&TrapSignal::Exit)
        && !trap_cmd.is_empty()
    {
        let saved_status = state.last_status;
        state.in_trap = true;
        let _ = eval_script_in_state(state, &trap_cmd).await;
        state.in_trap = false;
        state.last_status = saved_status;
    }
    Ok(())
}

pub fn eval_compound_list<'a>(state: &'a mut ShellState, list: &'a CompoundList) -> EvalFuture<'a> {
    Box::pin(async move {
        let mut last_code = state.last_status;
        for item in &list.0 {
            if state.cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
            tokio::task::yield_now().await;
            if state.cancel.is_cancelled() {
                return Err(RuntimeError::Cancelled);
            }
            let ast::CompoundListItem(and_or, sep) = item;
            match sep {
                SeparatorOperator::Async => {
                    let mut bg_state = state.fork_subshell(&and_or.to_string())?;
                    bg_state.fd_table.set(0, VirtualFd::DevNull);
                    let bg_pid = bg_state.current_pid;
                    state.last_bg_pid = Some(bg_pid);
                    let cmd_desc = and_or.to_string();
                    let and_or_owned = and_or.clone();
                    let bg_reg = Arc::clone(&bg_state.registry);
                    let bg_guard =
                        VirtualProcessGuard::new(Arc::clone(&bg_state.proc_table), bg_pid);
                    let handle = tokio::spawn(crate::python_bridge::with_active_registry(
                        bg_reg,
                        async move {
                            let code = match eval_and_or_list(&mut bg_state, &and_or_owned).await {
                                Ok((c, _)) => c,
                                Err(_) => 1,
                            };
                            drop(bg_state.fd_table);
                            bg_guard.finish(code);
                            code
                        },
                    ));
                    state.proc_table.register_bg_job(bg_pid, cmd_desc, handle);
                    last_code = 0;
                    state.last_status = 0;
                }
                SeparatorOperator::Sequence => {
                    let (code, flow) = eval_and_or_list(state, and_or).await?;
                    last_code = code;
                    state.last_status = code;
                    if flow != ControlFlow::None {
                        return Ok((code, flow));
                    }
                }
            }
        }
        Ok((last_code, ControlFlow::None))
    })
}

fn eval_and_or_list<'a>(state: &'a mut ShellState, list: &'a ast::AndOrList) -> EvalFuture<'a> {
    Box::pin(async move {
        let has_more = !list.additional.is_empty();
        let prev_suppress = state.suppress_errexit;
        if has_more {
            state.suppress_errexit = true;
        }
        let (mut code, mut flow) = eval_pipeline(state, &list.first).await?;
        state.suppress_errexit = prev_suppress;
        state.last_status = code;
        if flow != ControlFlow::None {
            return Ok((code, flow));
        }

        for (idx, item) in list.additional.iter().enumerate() {
            let is_last = idx + 1 == list.additional.len();
            let (should_run, pipeline) = match item {
                AndOr::And(p) => (code == 0, p),
                AndOr::Or(p) => (code != 0, p),
            };
            if should_run {
                let prev = state.suppress_errexit;
                if !is_last {
                    state.suppress_errexit = true;
                }
                let (c, f) = eval_pipeline(state, pipeline).await?;
                state.suppress_errexit = prev;
                code = c;
                flow = f;
                state.last_status = code;
                if flow != ControlFlow::None {
                    return Ok((code, flow));
                }
            }
        }

        Ok((code, ControlFlow::None))
    })
}

fn eval_pipeline<'a>(state: &'a mut ShellState, pipeline: &'a Pipeline) -> EvalFuture<'a> {
    Box::pin(async move {
        if state.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        if pipeline.seq.is_empty() {
            return Ok((0, ControlFlow::None));
        }

        if pipeline.seq.len() == 1 {
            let prev_suppress = state.suppress_errexit;
            if pipeline.bang {
                state.suppress_errexit = true;
            }
            let (raw_code, flow) = eval_command(state, &pipeline.seq[0]).await?;
            state.suppress_errexit = prev_suppress;
            state.pipestatus = vec![raw_code];

            let final_code = if pipeline.bang {
                i32::from(raw_code == 0)
            } else {
                raw_code
            };
            state.last_status = final_code;

            if flow != ControlFlow::None {
                return Ok((final_code, flow));
            }
            if !pipeline.bang && !state.suppress_errexit && final_code != 0 {
                if let Some(err_trap) = state.traps.get(&TrapSignal::Err).cloned()
                    && !state.in_trap
                {
                    state.in_trap = true;
                    let _ = eval_script_in_state(state, &err_trap).await;
                    state.in_trap = false;
                    state.last_status = final_code;
                }
                if state.options.errexit {
                    return Ok((final_code, ControlFlow::Exit(final_code)));
                }
            }
            return Ok((final_code, ControlFlow::None));
        }

        // Multi-stage concurrent pipeline with bounded pipes.
        let n = pipeline.seq.len();
        let mut pipes = Vec::with_capacity(n - 1);
        for _ in 0..(n - 1) {
            pipes.push(bounded_pipe(64));
        }

        let mut prev_reader = None;
        let mut handles = Vec::with_capacity(n);

        let mut pipe_iter = pipes.into_iter();
        for (idx, cmd) in pipeline.seq.iter().enumerate() {
            let next_pair = if idx + 1 < n { pipe_iter.next() } else { None };
            let (next_writer, next_reader) = match next_pair {
                Some((w, r)) => (Some(w), Some(r)),
                None => (None, None),
            };

            let mut stage_state = state.fork_subshell(&cmd.to_string())?;
            let stage_pid = stage_state.current_pid;
            if let Some(r) = prev_reader.take() {
                stage_state.fd_table.set(0, VirtualFd::PipeReader(r));
            }
            if let Some(w) = next_writer {
                stage_state.fd_table.set(1, VirtualFd::PipeWriter(w));
            }

            let cmd_owned = cmd.clone();
            let stage_reg = Arc::clone(&stage_state.registry);
            let stage_guard =
                VirtualProcessGuard::new(Arc::clone(&stage_state.proc_table), stage_pid);
            let handle = tokio::spawn(crate::python_bridge::with_active_registry(
                stage_reg,
                async move {
                    let res = eval_command(&mut stage_state, &cmd_owned).await;
                    drop(stage_state.fd_table);
                    let code = match &res {
                        Ok((c, _)) => *c,
                        Err(_) => 1,
                    };
                    stage_guard.finish(code);
                    res.map(|(c, _)| c)
                },
            ));
            handles.push(handle);
            prev_reader = next_reader;
        }
        drop(prev_reader);

        let mut statuses = Vec::with_capacity(n);
        let mut hard_err: Option<RuntimeError> = None;
        for h in handles {
            match h.await {
                Ok(Ok(code)) => statuses.push(code),
                Ok(Err(e)) => {
                    if hard_err.is_none() {
                        hard_err = Some(e);
                    }
                    statuses.push(1);
                }
                Err(_) => statuses.push(1),
            }
        }
        if let Some(err) = hard_err {
            return Err(err);
        }

        state.pipestatus = statuses.clone();
        let raw_code = if state.options.pipefail {
            statuses
                .iter()
                .rev()
                .copied()
                .find(|&c| c != 0)
                .unwrap_or(0)
        } else {
            statuses.last().copied().unwrap_or(0)
        };
        let final_code = if pipeline.bang {
            i32::from(raw_code == 0)
        } else {
            raw_code
        };
        state.last_status = final_code;

        if !pipeline.bang && !state.suppress_errexit && final_code != 0 {
            if let Some(err_trap) = state.traps.get(&TrapSignal::Err).cloned()
                && !state.in_trap
            {
                state.in_trap = true;
                let _ = eval_script_in_state(state, &err_trap).await;
                state.in_trap = false;
                state.last_status = final_code;
            }
            if state.options.errexit {
                return Ok((final_code, ControlFlow::Exit(final_code)));
            }
        }

        Ok((final_code, ControlFlow::None))
    })
}

fn eval_command<'a>(state: &'a mut ShellState, cmd: &'a Command) -> EvalFuture<'a> {
    Box::pin(async move {
        if state.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        match cmd {
            Command::Simple(simple) => eval_simple_command(state, simple).await,
            Command::Compound(compound, redirects) => {
                let saved_fds = if let Some(redir_list) = redirects {
                    let prev = state.fd_table.clone();
                    if let Err(msg) = apply_redirect_list(state, redir_list).await {
                        write_stderr_line(state, &msg).await;
                        state.fd_table = prev;
                        return Ok((1, ControlFlow::None));
                    }
                    Some(prev)
                } else {
                    None
                };

                let res = eval_compound_command(state, compound).await;
                if let Some(prev) = saved_fds {
                    state.fd_table = prev;
                }
                res
            }
            Command::Function(fdef) => {
                state
                    .functions
                    .insert(fdef.fname.value.clone(), fdef.clone());
                Ok((0, ControlFlow::None))
            }
        }
    })
}

fn eval_simple_command<'a>(state: &'a mut ShellState, simple: &'a SimpleCommand) -> EvalFuture<'a> {
    Box::pin(async move {
        // Alias check on unquoted command word.
        if let Some(word) = &simple.word_or_name
            && let Some(alias_val) = state.aliases.get(&word.value).cloned()
        {
            let mut rebuilt = alias_val;
            if let Some(suffix) = &simple.suffix {
                for item in &suffix.0 {
                    rebuilt.push(' ');
                    rebuilt.push_str(&item.to_string());
                }
            }
            if let Some(prefix) = &simple.prefix {
                let prefix_str = prefix.to_string();
                if !prefix_str.is_empty() {
                    rebuilt = format!("{prefix_str} {rebuilt}");
                }
            }
            // Temporarily remove alias to avoid infinite self-recursion.
            let saved_alias = state.aliases.remove(&word.value);
            let code_res = eval_script_in_state(state, &rebuilt).await;
            if let Some(av) = saved_alias {
                state.aliases.insert(word.value.clone(), av);
            }
            return Ok((code_res?, ControlFlow::None));
        }

        let mut assignments: Vec<&Assignment> = Vec::new();
        let mut redirects: Vec<IoRedirect> = Vec::new();
        let mut proc_subs: Vec<(ProcessSubstitutionKind, ast::SubshellCommand)> = Vec::new();
        let mut expanded_words: Vec<String> = Vec::new();
        let mut decl_assignments: Vec<&Assignment> = Vec::new();

        if let Some(prefix) = &simple.prefix {
            for item in &prefix.0 {
                match item {
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, _) => {
                        assignments.push(assign)
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(r) => redirects.push(r.clone()),
                    CommandPrefixOrSuffixItem::Word(w) => {
                        match expand_word_to_fields(state, w).await {
                            Ok(fields) => expanded_words.extend(fields),
                            Err(e) => {
                                write_stderr_line(state, &e.to_string()).await;
                                return Ok((1, ControlFlow::None));
                            }
                        }
                    }
                    CommandPrefixOrSuffixItem::ProcessSubstitution(k, sub) => {
                        proc_subs.push((k.clone(), sub.clone()));
                    }
                }
            }
        }

        if let Some(w) = &simple.word_or_name {
            match expand_word_to_fields(state, w).await {
                Ok(fields) => expanded_words.extend(fields),
                Err(e) => {
                    write_stderr_line(state, &e.to_string()).await;
                    return Ok((1, ControlFlow::None));
                }
            }
        }

        if let Some(suffix) = &simple.suffix {
            for item in &suffix.0 {
                let is_decl_cmd = expanded_words.first().is_some_and(|c| {
                    !state.functions.contains_key(c)
                        && matches!(
                            c.as_str(),
                            "declare" | "typeset" | "local" | "export" | "readonly"
                        )
                });
                match item {
                    CommandPrefixOrSuffixItem::Word(w) => {
                        match expand_word_to_fields(state, w).await {
                            Ok(fields) => expanded_words.extend(fields),
                            Err(e) => {
                                write_stderr_line(state, &e.to_string()).await;
                                return Ok((1, ControlFlow::None));
                            }
                        }
                    }
                    CommandPrefixOrSuffixItem::AssignmentWord(assign, w) => {
                        if is_decl_cmd {
                            decl_assignments.push(assign);
                        } else {
                            match expand_word_to_fields(state, w).await {
                                Ok(fields) => expanded_words.extend(fields),
                                Err(e) => {
                                    write_stderr_line(state, &e.to_string()).await;
                                    return Ok((1, ControlFlow::None));
                                }
                            }
                        }
                    }
                    CommandPrefixOrSuffixItem::IoRedirect(r) => redirects.push(r.clone()),
                    CommandPrefixOrSuffixItem::ProcessSubstitution(k, sub) => {
                        proc_subs.push((k.clone(), sub.clone()));
                    }
                }
            }
        }

        for (kind, sub) in proc_subs {
            match spawn_process_substitution(state, &kind, &sub).await {
                Ok(fd_path) => expanded_words.push(fd_path),
                Err(e) => {
                    write_stderr_line(state, &e.to_string()).await;
                    return Ok((1, ControlFlow::None));
                }
            }
        }

        let is_bare_exec =
            expanded_words.first().map(String::as_str) == Some("exec") && expanded_words.len() == 1;

        let saved_fds = if !redirects.is_empty() {
            let prev = state.fd_table.clone();
            for redir in &redirects {
                if let Err(msg) = apply_io_redirect(state, redir).await {
                    write_stderr_line(state, &msg).await;
                    state.fd_table = prev;
                    return Ok((1, ControlFlow::None));
                }
            }
            if is_bare_exec { None } else { Some(prev) }
        } else {
            None
        };

        // Case 1: Assignment-only command (`x=1 y=$(echo 2)`).
        if expanded_words.is_empty() {
            let mut status = 0;
            state.cmd_sub_status = None;
            for assign in assignments {
                if let Err(e) = apply_assignment(state, assign).await {
                    write_stderr_line(state, &e).await;
                    status = 1;
                    break;
                }
            }
            if status == 0 {
                status = state.cmd_sub_status.take().unwrap_or(0);
            } else {
                state.cmd_sub_status = None;
            }
            if let Some(prev) = saved_fds {
                state.fd_table = prev;
            }
            return Ok((status, ControlFlow::None));
        }

        let cmd_name = expanded_words.remove(0);

        // Prefix assignments:
        let is_special = is_special_builtin(&cmd_name) && state.options.posix;
        let mut env_overrides = BTreeMap::new();
        let mut saved_vars: Vec<(String, Option<ShellVar>)> = Vec::new();

        if !assignments.is_empty() {
            for assign in assignments {
                if is_special {
                    if let Err(e) = apply_assignment(state, assign).await {
                        write_stderr_line(state, &e).await;
                        if let Some(prev) = saved_fds {
                            state.fd_table = prev;
                        }
                        return Ok((1, ControlFlow::None));
                    }
                    if let Some(v) = state.vars.get_mut(assign.name.base_name()) {
                        v.exported = true;
                    }
                } else {
                    let base = assign.name.base_name().to_owned();
                    let val_str = match &assign.value {
                        AssignmentValue::Scalar(w) => {
                            match expand_assignment_scalar(state, &w.value).await {
                                Ok(s) => s,
                                Err(e) => {
                                    write_stderr_line(state, &e.to_string()).await;
                                    if let Some(prev) = saved_fds {
                                        state.fd_table = prev;
                                    }
                                    return Ok((1, ControlFlow::None));
                                }
                            }
                        }
                        AssignmentValue::Array(_) => String::new(),
                    };
                    env_overrides.insert(base.clone(), val_str.clone());
                    saved_vars.push((base.clone(), state.vars.get(&base).cloned()));
                    let _ = state.set_scalar(&base, val_str);
                    if let Some(v) = state.vars.get_mut(&base) {
                        v.exported = true;
                    }
                }
            }
        }

        if state.options.xtrace {
            let trace = if expanded_words.is_empty() {
                format!("+ {cmd_name}")
            } else {
                format!("+ {cmd_name} {}", expanded_words.join(" "))
            };
            write_stderr_line(state, &trace).await;
        }

        let res = if !decl_assignments.is_empty() {
            exec_declaration_with_assignments(state, &cmd_name, &expanded_words, &decl_assignments)
                .await
        } else {
            invoke_command_name_with_env(state, &cmd_name, &expanded_words, true, &env_overrides)
                .await
        };

        for (k, prev) in saved_vars {
            match prev {
                Some(v) => {
                    state.vars.insert(k, v);
                }
                None => {
                    state.vars.remove(&k);
                }
            }
        }
        if let Some(prev) = saved_fds {
            state.fd_table = prev;
        }

        let _ = state.set_scalar(
            "_",
            expanded_words
                .last()
                .cloned()
                .unwrap_or_else(|| cmd_name.clone()),
        );
        res
    })
}

async fn exec_declaration_with_assignments(
    state: &mut ShellState,
    cmd_name: &str,
    words: &[String],
    decl_assignments: &[&Assignment],
) -> Result<(i32, ControlFlow), RuntimeError> {
    if matches!(cmd_name, "export" | "readonly") {
        let mut has_plain_or_print = false;
        let mut unexport = false;
        for w in words {
            if w == "-n" && cmd_name == "export" {
                unexport = true;
            } else if w != "--" {
                has_plain_or_print = true;
            }
        }
        if has_plain_or_print
            && let Some(out) = try_exec_builtin(state, cmd_name, words, true).await?
            && out.code != 0
        {
            return Ok((out.code, out.flow));
        }
        for assign in decl_assignments {
            if let Err(e) = apply_assignment(state, assign).await {
                write_stderr_line(state, &format!("{cmd_name}: {e}")).await;
                return Ok((1, ControlFlow::None));
            }
            let target = state.resolve_nameref(assign.name.base_name());
            if let Some(v) = state.vars.get_mut(&target) {
                if cmd_name == "export" {
                    v.exported = !unexport;
                } else {
                    v.readonly = true;
                }
            }
        }
        return Ok((0, ControlFlow::None));
    }

    let is_local = cmd_name == "local";
    let mut opt_array = false;
    let mut opt_assoc = false;
    let mut opt_int = false;
    let mut opt_ro = false;
    let mut opt_exp = false;
    let mut opt_nameref = false;
    let mut opt_print = false;
    let mut plain_words = Vec::new();
    let mut has_plain_items = false;

    for w in words {
        if w.starts_with('-') && w.len() > 1 && w != "--" {
            for c in w[1..].chars() {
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
            plain_words.push(w.clone());
        } else if w != "--" {
            has_plain_items = true;
            plain_words.push(w.clone());
        }
    }

    if (has_plain_items || opt_print)
        && let Some(out) = try_exec_builtin(state, cmd_name, &plain_words, true).await?
        && out.code != 0
    {
        return Ok((out.code, out.flow));
    }

    for assign in decl_assignments {
        let raw_name = assign.name.base_name();
        if is_local {
            state.mark_local(raw_name);
        }
        if opt_nameref && let Some(v) = state.vars.get_mut(raw_name) {
            v.nameref = false;
        }
        let target = if opt_nameref {
            raw_name.to_owned()
        } else {
            state.resolve_nameref(raw_name)
        };

        if opt_assoc {
            let need_init = !matches!(
                state.vars.get(&target).map(|v| &v.value),
                Some(VarValue::AssocArray(_))
            );
            if need_init {
                state.vars.insert(
                    target.clone(),
                    ShellVar {
                        value: VarValue::AssocArray(BTreeMap::new()),
                        exported: opt_exp || state.options.allexport,
                        readonly: false,
                        integer: opt_int,
                        nameref: false,
                    },
                );
            }
        } else if opt_array {
            let need_init = !matches!(
                state.vars.get(&target).map(|v| &v.value),
                Some(VarValue::IndexedArray(_))
            );
            if need_init {
                state.vars.insert(
                    target.clone(),
                    ShellVar {
                        value: VarValue::IndexedArray(BTreeMap::new()),
                        exported: opt_exp || state.options.allexport,
                        readonly: false,
                        integer: opt_int,
                        nameref: false,
                    },
                );
            }
        } else if opt_int {
            if let Some(v) = state.vars.get_mut(&target) {
                v.integer = true;
            } else {
                let mut v = ShellVar::scalar(String::new(), opt_exp || state.options.allexport);
                v.integer = true;
                state.vars.insert(target.clone(), v);
            }
        }

        if let Err(e) = apply_assignment(state, assign).await {
            write_stderr_line(state, &format!("{cmd_name}: {e}")).await;
            return Ok((1, ControlFlow::None));
        }

        if let Some(v) = state.vars.get_mut(&target) {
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

    Ok((0, ControlFlow::None))
}

async fn apply_assignment(state: &mut ShellState, assign: &Assignment) -> Result<(), String> {
    match (&assign.name, &assign.value) {
        (AssignmentName::VariableName(name), AssignmentValue::Scalar(w)) => {
            let val = expand_assignment_scalar(state, &w.value)
                .await
                .map_err(|e| e.to_string())?;
            if assign.append {
                state.append_scalar(name, &val)
            } else {
                state.set_scalar(name, val)
            }
        }
        (AssignmentName::ArrayElementName(name, idx_str), AssignmentValue::Scalar(w)) => {
            let val = expand_assignment_scalar(state, &w.value)
                .await
                .map_err(|e| e.to_string())?;
            let resolved = state.resolve_nameref(name);
            if let Some(existing) = state.vars.get(&resolved)
                && existing.readonly
            {
                return Err(format!("{resolved}: readonly variable"));
            }
            let is_assoc = matches!(
                state.vars.get(&resolved).map(|v| &v.value),
                Some(VarValue::AssocArray(_))
            );
            if is_assoc {
                let key = expand_assignment_scalar(state, idx_str)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(var) = state.vars.get_mut(&resolved)
                    && let VarValue::AssocArray(map) = &mut var.value
                {
                    if assign.append {
                        let cur = map.get(&key).cloned().unwrap_or_default();
                        map.insert(key, format!("{cur}{val}"));
                    } else {
                        map.insert(key, val);
                    }
                }
            } else {
                let exp_idx = expand_arith_text(state, idx_str)
                    .await
                    .map_err(|e| e.to_string())?;
                let parsed =
                    brush_parser::arithmetic::parse(&exp_idx).map_err(|e| e.to_string())?;
                let idx = eval_arith_expr(state, &parsed)?;
                let allexport = state.options.allexport;
                let entry = state.vars.entry(resolved).or_insert_with(|| ShellVar {
                    value: VarValue::IndexedArray(BTreeMap::new()),
                    exported: allexport,
                    readonly: false,
                    integer: false,
                    nameref: false,
                });
                let map = match &mut entry.value {
                    VarValue::IndexedArray(m) => m,
                    VarValue::Scalar(prev) => {
                        let mut m = BTreeMap::new();
                        if !prev.is_empty() {
                            m.insert(0, prev.clone());
                        }
                        entry.value = VarValue::IndexedArray(m);
                        match &mut entry.value {
                            VarValue::IndexedArray(m) => m,
                            _ => return Ok(()),
                        }
                    }
                    VarValue::AssocArray(_) => return Ok(()),
                };
                let pos = idx.max(0) as usize;
                if assign.append {
                    let cur = map.get(&pos).cloned().unwrap_or_default();
                    map.insert(pos, format!("{cur}{val}"));
                } else {
                    map.insert(pos, val);
                }
            }
            Ok(())
        }
        (AssignmentName::VariableName(name), AssignmentValue::Array(items)) => {
            let resolved = state.resolve_nameref(name);
            if let Some(existing) = state.vars.get(&resolved)
                && existing.readonly
            {
                return Err(format!("{resolved}: readonly variable"));
            }
            let is_assoc = matches!(
                state.vars.get(&resolved).map(|v| &v.value),
                Some(VarValue::AssocArray(_))
            );
            if is_assoc {
                let mut map = if assign.append {
                    match state.vars.get(&resolved).map(|v| &v.value) {
                        Some(VarValue::AssocArray(m)) => m.clone(),
                        _ => BTreeMap::new(),
                    }
                } else {
                    BTreeMap::new()
                };
                for (k_opt, v_word) in items {
                    let v = expand_word_to_string(state, v_word)
                        .await
                        .map_err(|e| e.to_string())?;
                    if let Some(k_word) = k_opt {
                        let k = expand_word_to_string(state, k_word)
                            .await
                            .map_err(|e| e.to_string())?;
                        map.insert(k, v);
                    }
                }
                let allexport = state.options.allexport;
                state.vars.insert(
                    resolved,
                    ShellVar {
                        value: VarValue::AssocArray(map),
                        exported: allexport,
                        readonly: false,
                        integer: false,
                        nameref: false,
                    },
                );
            } else {
                let mut map = if assign.append {
                    match state.vars.get(&resolved).map(|v| &v.value) {
                        Some(VarValue::IndexedArray(m)) => m.clone(),
                        _ => BTreeMap::new(),
                    }
                } else {
                    BTreeMap::new()
                };
                let mut next_idx = map.keys().max().map(|k| k + 1).unwrap_or(0);
                for (k_opt, v_word) in items {
                    if let Some(k_word) = k_opt {
                        let exp_k = expand_arith_text(state, &k_word.value)
                            .await
                            .map_err(|e| e.to_string())?;
                        let parsed =
                            brush_parser::arithmetic::parse(&exp_k).map_err(|e| e.to_string())?;
                        let idx = eval_arith_expr(state, &parsed)?.max(0) as usize;
                        let v = expand_word_to_string(state, v_word)
                            .await
                            .map_err(|e| e.to_string())?;
                        map.insert(idx, v);
                        next_idx = idx + 1;
                    } else {
                        let fields = expand_word_to_fields(state, v_word)
                            .await
                            .map_err(|e| e.to_string())?;
                        for f in fields {
                            map.insert(next_idx, f);
                            next_idx += 1;
                        }
                    }
                }
                let allexport = state.options.allexport;
                state.vars.insert(
                    resolved,
                    ShellVar {
                        value: VarValue::IndexedArray(map),
                        exported: allexport,
                        readonly: false,
                        integer: false,
                        nameref: false,
                    },
                );
            }
            Ok(())
        }
        (AssignmentName::ArrayElementName(_, _), AssignmentValue::Array(_)) => {
            Err("nested arrays are not supported".to_owned())
        }
    }
}

/// Invoke a command name across functions, builtins, and [`CommandRegistry`](crate::CommandRegistry).
pub fn invoke_command_name<'a>(
    state: &'a mut ShellState,
    cmd_name: &'a str,
    args: &'a [String],
    allow_functions: bool,
) -> EvalFuture<'a> {
    Box::pin(async move {
        let empty = BTreeMap::new();
        invoke_command_name_with_env(state, cmd_name, args, allow_functions, &empty).await
    })
}

fn invoke_command_name_with_env<'a>(
    state: &'a mut ShellState,
    cmd_name: &'a str,
    args: &'a [String],
    allow_functions: bool,
    env_overrides: &'a BTreeMap<String, String>,
) -> EvalFuture<'a> {
    Box::pin(async move {
        if allow_functions && let Some(fdef) = state.functions.get(cmd_name).cloned() {
            let saved_pos = std::mem::replace(&mut state.positional_args, args.to_vec());
            state.push_scope();
            state.function_depth += 1;

            let saved_fds = if let Some(redir_list) = &fdef.body.1 {
                let prev = state.fd_table.clone();
                if let Err(msg) = apply_redirect_list(state, redir_list).await {
                    write_stderr_line(state, &msg).await;
                    state.fd_table = prev;
                    state.function_depth = state.function_depth.saturating_sub(1);
                    state.pop_scope();
                    state.positional_args = saved_pos;
                    return Ok((1, ControlFlow::None));
                }
                Some(prev)
            } else {
                None
            };

            let res = eval_compound_command(state, &fdef.body.0).await;

            if let Some(prev) = saved_fds {
                state.fd_table = prev;
            }
            state.function_depth = state.function_depth.saturating_sub(1);
            state.pop_scope();
            state.positional_args = saved_pos;

            let (code, flow) = res?;
            return match flow {
                ControlFlow::Return(rc) => Ok((rc, ControlFlow::None)),
                other => Ok((code, other)),
            };
        }

        if let Some(outcome) = try_exec_builtin(state, cmd_name, args, allow_functions).await? {
            return Ok((outcome.code, outcome.flow));
        }

        let path_env = state.get_var("PATH").unwrap_or_default();
        let proc_info = state.proc_info();
        match state.registry.resolve_command(
            &state.vfs, &proc_info, &state.cwd, &path_env, cmd_name, args,
        ) {
            Ok(ResolvedCommand::Provider {
                provider,
                argv0,
                args: resolved_args,
                ..
            }) => {
                let child_pid = state.proc_table.spawn_process(
                    state.current_pid,
                    state.uid,
                    state.gid,
                    state.umask,
                    state.cwd.clone(),
                    &argv0,
                    &resolved_args,
                    &state.fd_table,
                    state.subshell_depth,
                    &state.limits,
                )?;
                let child_guard =
                    VirtualProcessGuard::new(Arc::clone(&state.proc_table), child_pid);
                let mut child_fds = state.fd_table.clone();
                child_fds.close_on_exec();
                let child_ctx = state.child_process_context(
                    child_pid,
                    argv0,
                    resolved_args,
                    child_fds,
                    env_overrides,
                );
                let exec_res = provider.execute(child_ctx).await;
                let code = match &exec_res {
                    Ok(st) => st.code(),
                    Err(e) => {
                        if matches!(
                            e,
                            RuntimeError::Cancelled
                                | RuntimeError::Timeout
                                | RuntimeError::ProcessLimit
                        ) {
                            child_guard.finish(1);
                            return Err(match e {
                                RuntimeError::Cancelled => RuntimeError::Cancelled,
                                RuntimeError::Timeout => RuntimeError::Timeout,
                                RuntimeError::ProcessLimit => RuntimeError::ProcessLimit,
                                _ => RuntimeError::Cancelled,
                            });
                        }
                        write_stderr_line(state, &format!("{cmd_name}: {e}")).await;
                        1
                    }
                };
                child_guard.finish(code);
                Ok((code, ControlFlow::None))
            }
            Ok(ResolvedCommand::Script {
                vfs_path,
                contents,
                argv0,
                args: script_args,
            }) => {
                let mut sub = state.fork_subshell(&argv0)?;
                let sub_pid = sub.current_pid;
                let sub_guard = VirtualProcessGuard::new(Arc::clone(&sub.proc_table), sub_pid);
                sub.arg0 = vfs_path.as_str().to_owned();
                sub.positional_args = script_args;
                for (k, v) in env_overrides {
                    let _ = sub.set_scalar(k, v.clone());
                }
                let res = eval_script_in_state(&mut sub, &contents).await;
                let code = match &res {
                    Ok(c) => *c,
                    Err(_) => 1,
                };
                sub_guard.finish(code);
                Ok((res?, ControlFlow::None))
            }
            Err(err) => {
                let msg = format!("potemkin: {}", err.message());
                write_stderr_line(state, &msg).await;
                let code = match err {
                    CommandResolveError::NotFound(_) => 127,
                    CommandResolveError::PermissionDenied(_)
                    | CommandResolveError::IsADirectory(_)
                    | CommandResolveError::ExecFormatError(_) => 126,
                };
                Ok((code, ControlFlow::None))
            }
        }
    })
}

fn eval_compound_command<'a>(
    state: &'a mut ShellState,
    compound: &'a CompoundCommand,
) -> EvalFuture<'a> {
    Box::pin(async move {
        match compound {
            CompoundCommand::BraceGroup(bg) => eval_compound_list(state, &bg.list).await,
            CompoundCommand::Subshell(sub) => {
                let mut sub_state = state.fork_subshell("(...)")?;
                let sub_pid = sub_state.current_pid;
                let sub_guard =
                    VirtualProcessGuard::new(Arc::clone(&sub_state.proc_table), sub_pid);
                let res = eval_compound_list(&mut sub_state, &sub.list).await;
                let code = match &res {
                    Ok((c, _)) => *c,
                    Err(_) => 1,
                };
                let _ = run_exit_trap(&mut sub_state).await;
                sub_guard.finish(code);
                let (c, _) = res?;
                Ok((c, ControlFlow::None))
            }
            CompoundCommand::IfClause(if_cmd) => {
                let prev = state.suppress_errexit;
                state.suppress_errexit = true;
                let (cond_code, cond_flow) = eval_compound_list(state, &if_cmd.condition).await?;
                state.suppress_errexit = prev;
                if cond_flow != ControlFlow::None {
                    return Ok((cond_code, cond_flow));
                }
                if cond_code == 0 {
                    return eval_compound_list(state, &if_cmd.then).await;
                }
                if let Some(elses) = &if_cmd.elses {
                    for clause in elses {
                        if let Some(elif_cond) = &clause.condition {
                            let prev_e = state.suppress_errexit;
                            state.suppress_errexit = true;
                            let (ec, ef) = eval_compound_list(state, elif_cond).await?;
                            state.suppress_errexit = prev_e;
                            if ef != ControlFlow::None {
                                return Ok((ec, ef));
                            }
                            if ec == 0 {
                                return eval_compound_list(state, &clause.body).await;
                            }
                        } else {
                            return eval_compound_list(state, &clause.body).await;
                        }
                    }
                }
                Ok((0, ControlFlow::None))
            }
            CompoundCommand::ForClause(for_cmd) => {
                let items = if let Some(words) = &for_cmd.values {
                    let mut expanded = Vec::new();
                    for w in words {
                        expanded.extend(expand_word_to_fields(state, w).await?);
                    }
                    expanded
                } else {
                    state.positional_args.clone()
                };

                state.loop_depth += 1;
                let mut last_code = 0;
                for val in items {
                    if let Err(e) = state.set_scalar(&for_cmd.variable_name, val) {
                        write_stderr_line(state, &e).await;
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Ok((1, ControlFlow::None));
                    }
                    let (code, flow) = eval_compound_list(state, &for_cmd.body.list).await?;
                    last_code = code;
                    match flow {
                        ControlFlow::None => {}
                        ControlFlow::Break(n) => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            if n <= 1 {
                                return Ok((last_code, ControlFlow::None));
                            }
                            return Ok((last_code, ControlFlow::Break(n - 1)));
                        }
                        ControlFlow::Continue(n) => {
                            if n <= 1 {
                                continue;
                            }
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((last_code, ControlFlow::Continue(n - 1)));
                        }
                        other => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((last_code, other));
                        }
                    }
                }
                state.loop_depth = state.loop_depth.saturating_sub(1);
                Ok((last_code, ControlFlow::None))
            }
            CompoundCommand::ArithmeticForClause(afor) => {
                if let Some(init) = &afor.initializer {
                    let exp = expand_arith_text(state, &init.value).await?;
                    let parsed = brush_parser::arithmetic::parse(&exp)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                    if let Err(e) = eval_arith_expr(state, &parsed) {
                        write_stderr_line(state, &e).await;
                        return Ok((1, ControlFlow::None));
                    }
                }
                state.loop_depth += 1;
                let mut last_code = 0;
                loop {
                    if state.cancel.is_cancelled() {
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Err(RuntimeError::Cancelled);
                    }
                    tokio::task::yield_now().await;
                    if state.cancel.is_cancelled() {
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Err(RuntimeError::Cancelled);
                    }
                    if let Some(cond) = &afor.condition {
                        let exp = expand_arith_text(state, &cond.value).await?;
                        let parsed = brush_parser::arithmetic::parse(&exp)
                            .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                        let cval = match eval_arith_expr(state, &parsed) {
                            Ok(v) => v,
                            Err(e) => {
                                write_stderr_line(state, &e).await;
                                state.loop_depth = state.loop_depth.saturating_sub(1);
                                return Ok((1, ControlFlow::None));
                            }
                        };
                        if cval == 0 {
                            break;
                        }
                    }
                    let (code, flow) = eval_compound_list(state, &afor.body.list).await?;
                    last_code = code;
                    match flow {
                        ControlFlow::None => {}
                        ControlFlow::Break(n) => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            if n <= 1 {
                                return Ok((last_code, ControlFlow::None));
                            }
                            return Ok((last_code, ControlFlow::Break(n - 1)));
                        }
                        ControlFlow::Continue(n) => {
                            if n > 1 {
                                state.loop_depth = state.loop_depth.saturating_sub(1);
                                return Ok((last_code, ControlFlow::Continue(n - 1)));
                            }
                        }
                        other => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((last_code, other));
                        }
                    }
                    if let Some(upd) = &afor.updater {
                        let exp = expand_arith_text(state, &upd.value).await?;
                        let parsed = brush_parser::arithmetic::parse(&exp)
                            .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                        if let Err(e) = eval_arith_expr(state, &parsed) {
                            write_stderr_line(state, &e).await;
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((1, ControlFlow::None));
                        }
                    }
                }
                state.loop_depth = state.loop_depth.saturating_sub(1);
                Ok((last_code, ControlFlow::None))
            }
            CompoundCommand::WhileClause(w) | CompoundCommand::UntilClause(w) => {
                let is_until = matches!(compound, CompoundCommand::UntilClause(_));
                state.loop_depth += 1;
                let mut last_code = 0;
                loop {
                    if state.cancel.is_cancelled() {
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Err(RuntimeError::Cancelled);
                    }
                    tokio::task::yield_now().await;
                    if state.cancel.is_cancelled() {
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Err(RuntimeError::Cancelled);
                    }
                    let prev = state.suppress_errexit;
                    state.suppress_errexit = true;
                    let (cond_code, cond_flow) = eval_compound_list(state, &w.0).await?;
                    state.suppress_errexit = prev;
                    if cond_flow != ControlFlow::None {
                        state.loop_depth = state.loop_depth.saturating_sub(1);
                        return Ok((cond_code, cond_flow));
                    }
                    let keep_going = if is_until {
                        cond_code != 0
                    } else {
                        cond_code == 0
                    };
                    if !keep_going {
                        break;
                    }
                    let (code, flow) = eval_compound_list(state, &w.1.list).await?;
                    last_code = code;
                    match flow {
                        ControlFlow::None => {}
                        ControlFlow::Break(n) => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            if n <= 1 {
                                return Ok((last_code, ControlFlow::None));
                            }
                            return Ok((last_code, ControlFlow::Break(n - 1)));
                        }
                        ControlFlow::Continue(n) => {
                            if n <= 1 {
                                continue;
                            }
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((last_code, ControlFlow::Continue(n - 1)));
                        }
                        other => {
                            state.loop_depth = state.loop_depth.saturating_sub(1);
                            return Ok((last_code, other));
                        }
                    }
                }
                state.loop_depth = state.loop_depth.saturating_sub(1);
                Ok((last_code, ControlFlow::None))
            }
            CompoundCommand::CaseClause(case_cmd) => {
                let target = expand_word_to_string(state, &case_cmd.value).await?;
                let mut fallthrough = false;
                let mut last_code = 0;
                for item in &case_cmd.cases {
                    let matched = if fallthrough {
                        true
                    } else {
                        let mut any = false;
                        for pat_word in &item.patterns {
                            let pat = expand_word_to_pattern(state, pat_word).await?;
                            if match_pattern(&pat, &target, state.options.extglob, false) {
                                any = true;
                                break;
                            }
                        }
                        any
                    };
                    if matched {
                        if let Some(body) = &item.cmd {
                            let (c, flow) = eval_compound_list(state, body).await?;
                            last_code = c;
                            if flow != ControlFlow::None {
                                return Ok((last_code, flow));
                            }
                        }
                        match item.post_action {
                            CaseItemPostAction::ExitCase => break,
                            CaseItemPostAction::UnconditionallyExecuteNextCaseItem => {
                                fallthrough = true;
                            }
                            CaseItemPostAction::ContinueEvaluatingCases => {
                                fallthrough = false;
                            }
                        }
                    }
                }
                Ok((last_code, ControlFlow::None))
            }
            CompoundCommand::Arithmetic(arith) => {
                let exp = expand_arith_text(state, &arith.expr.value).await?;
                let parsed = match brush_parser::arithmetic::parse(&exp) {
                    Ok(e) => e,
                    Err(e) => {
                        write_stderr_line(state, &format!("arithmetic: {e}")).await;
                        return Ok((1, ControlFlow::None));
                    }
                };
                match eval_arith_expr(state, &parsed) {
                    Ok(val) => Ok((i32::from(val == 0), ControlFlow::None)),
                    Err(e) => {
                        write_stderr_line(state, &format!("arithmetic: {e}")).await;
                        Ok((1, ControlFlow::None))
                    }
                }
            }
            CompoundCommand::ExtendedTest(ext) => {
                match eval_extended_test(state, &ext.expr).await {
                    Ok(true) => Ok((0, ControlFlow::None)),
                    Ok(false) => Ok((1, ControlFlow::None)),
                    Err(e) => {
                        write_stderr_line(state, &format!("[[ ]]: {e}")).await;
                        Ok((2, ControlFlow::None))
                    }
                }
            }
            CompoundCommand::Coprocess(coproc) => {
                let name = match &coproc.name {
                    Some(w) => expand_word_to_string(state, w).await?,
                    None => "COPROC".to_owned(),
                };
                let (in_tx, in_rx) = bounded_pipe(32);
                let (out_tx, out_rx) = bounded_pipe(32);
                let in_fd_num = state.fd_table.alloc(VirtualFd::PipeWriter(in_tx));
                let out_fd_num = state.fd_table.alloc(VirtualFd::PipeReader(out_rx));

                let mut map = BTreeMap::new();
                map.insert(0, out_fd_num.to_string());
                map.insert(1, in_fd_num.to_string());
                state.vars.insert(
                    name.clone(),
                    ShellVar {
                        value: VarValue::IndexedArray(map),
                        exported: false,
                        readonly: false,
                        integer: false,
                        nameref: false,
                    },
                );

                let mut sub = state.fork_subshell(&format!("coproc {name}"))?;
                let sub_pid = sub.current_pid;
                sub.fd_table.set(0, VirtualFd::PipeReader(in_rx));
                sub.fd_table.set(1, VirtualFd::PipeWriter(out_tx));
                let body = (*coproc.body).clone();
                let coproc_reg = Arc::clone(&sub.registry);
                let coproc_guard = VirtualProcessGuard::new(Arc::clone(&sub.proc_table), sub_pid);
                let handle = tokio::spawn(crate::python_bridge::with_active_registry(
                    coproc_reg,
                    async move {
                        let code = match eval_command(&mut sub, &body).await {
                            Ok((c, _)) => c,
                            Err(_) => 1,
                        };
                        drop(sub.fd_table);
                        coproc_guard.finish(code);
                        code
                    },
                ));
                let _ = state.set_scalar(&format!("{name}_PID"), sub_pid.to_string());
                state.last_bg_pid = Some(sub_pid);
                state
                    .proc_table
                    .register_bg_job(sub_pid, format!("coproc {name}"), handle);
                Ok((0, ControlFlow::None))
            }
        }
    })
}

fn eval_extended_test<'a>(
    state: &'a mut ShellState,
    expr: &'a ExtendedTestExpr,
) -> Pin<Box<dyn Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        match expr {
            ExtendedTestExpr::And(l, r) => {
                if !eval_extended_test(state, l).await? {
                    Ok(false)
                } else {
                    eval_extended_test(state, r).await
                }
            }
            ExtendedTestExpr::Or(l, r) => {
                if eval_extended_test(state, l).await? {
                    Ok(true)
                } else {
                    eval_extended_test(state, r).await
                }
            }
            ExtendedTestExpr::Not(inner) => Ok(!eval_extended_test(state, inner).await?),
            ExtendedTestExpr::Parenthesized(inner) => eval_extended_test(state, inner).await,
            ExtendedTestExpr::UnaryTest(pred, word) => {
                let val = expand_word_to_string(state, word).await?;
                eval_unary_predicate(state, pred, &val)
                    .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))
            }
            ExtendedTestExpr::BinaryTest(pred, lw, rw) => {
                let left = expand_word_to_string(state, lw).await?;
                let right_pat: Vec<PatChar> = expand_word_to_pattern(state, rw).await?;
                let right = expand_word_to_string(state, rw).await?;
                if matches!(
                    pred,
                    ast::BinaryPredicate::StringMatchesRegex
                        | ast::BinaryPredicate::StringContainsSubstring
                ) {
                    if let Some(caps) = eval_regex_match_captures(&right, &left) {
                        let mut map = BTreeMap::new();
                        for (i, cap) in caps.into_iter().enumerate() {
                            map.insert(i, cap);
                        }
                        state.vars.insert(
                            "BASH_REMATCH".to_owned(),
                            ShellVar {
                                value: VarValue::IndexedArray(map),
                                exported: false,
                                readonly: false,
                                integer: false,
                                nameref: false,
                            },
                        );
                        return Ok(true);
                    }
                    state.vars.remove("BASH_REMATCH");
                    return Ok(false);
                }
                eval_binary_predicate_strs(state, pred, &left, &right, Some(&right_pat))
                    .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))
            }
        }
    })
}

async fn apply_redirect_list(state: &mut ShellState, list: &RedirectList) -> Result<(), String> {
    for r in &list.0 {
        apply_io_redirect(state, r).await?;
    }
    Ok(())
}

async fn apply_io_redirect(state: &mut ShellState, redir: &IoRedirect) -> Result<(), String> {
    match redir {
        IoRedirect::File(fd_opt, kind, target) => {
            let default_fd = match kind {
                IoFileRedirectKind::Read
                | IoFileRedirectKind::ReadAndWrite
                | IoFileRedirectKind::DuplicateInput => 0,
                IoFileRedirectKind::Write
                | IoFileRedirectKind::Append
                | IoFileRedirectKind::Clobber
                | IoFileRedirectKind::DuplicateOutput => 1,
            };
            let fd_num = fd_opt.map(|n| n.max(0) as u32).unwrap_or(default_fd);

            match (kind, target) {
                (
                    IoFileRedirectKind::DuplicateInput | IoFileRedirectKind::DuplicateOutput,
                    IoFileRedirectTarget::Fd(src),
                ) => {
                    state
                        .fd_table
                        .dup2(*src as u32, fd_num)
                        .map_err(|e| format!("{src}: {e}"))?;
                    Ok(())
                }
                (
                    IoFileRedirectKind::DuplicateInput | IoFileRedirectKind::DuplicateOutput,
                    IoFileRedirectTarget::Duplicate(w),
                ) => {
                    let s = expand_word_to_string(state, w)
                        .await
                        .map_err(|e| e.to_string())?;
                    if s == "-" {
                        let _ = state.fd_table.close(fd_num);
                        return Ok(());
                    }
                    if let Ok(src_fd) = s.parse::<u32>() {
                        state
                            .fd_table
                            .dup2(src_fd, fd_num)
                            .map_err(|e| format!("{src_fd}: {e}"))?;
                        return Ok(());
                    }
                    if matches!(kind, IoFileRedirectKind::DuplicateOutput) && fd_opt.is_none() {
                        let vfd = open_vfs_redirect(state, &s, IoFileRedirectKind::Write)?;
                        state.fd_table.set(1, vfd.clone());
                        state.fd_table.set(2, vfd);
                        return Ok(());
                    }
                    Err(format!("{s}: ambiguous redirect"))
                }
                (_, IoFileRedirectTarget::Filename(w)) => {
                    let s = expand_word_to_string(state, w)
                        .await
                        .map_err(|e| e.to_string())?;
                    let vfd = open_vfs_redirect(state, &s, kind.clone())?;
                    state.fd_table.set(fd_num, vfd);
                    Ok(())
                }
                (_, IoFileRedirectTarget::ProcessSubstitution(pk, sub)) => {
                    let path_str = spawn_process_substitution(state, pk, sub)
                        .await
                        .map_err(|e| e.to_string())?;
                    let fd_idx: u32 = path_str
                        .strip_prefix("/dev/fd/")
                        .and_then(|n| n.parse().ok())
                        .ok_or_else(|| "invalid process substitution fd".to_owned())?;
                    state
                        .fd_table
                        .dup2(fd_idx, fd_num)
                        .map_err(|e| e.to_string())?;
                    Ok(())
                }
                (_, IoFileRedirectTarget::Fd(src)) => {
                    state
                        .fd_table
                        .dup2(*src as u32, fd_num)
                        .map_err(|e| e.to_string())?;
                    Ok(())
                }
                (_, IoFileRedirectTarget::Duplicate(w)) => {
                    let s = expand_word_to_string(state, w)
                        .await
                        .map_err(|e| e.to_string())?;
                    let vfd = open_vfs_redirect(state, &s, kind.clone())?;
                    state.fd_table.set(fd_num, vfd);
                    Ok(())
                }
            }
        }
        IoRedirect::OutputAndError(target, append) => {
            let s = expand_word_to_string(state, target)
                .await
                .map_err(|e| e.to_string())?;
            let kind = if *append {
                IoFileRedirectKind::Append
            } else {
                IoFileRedirectKind::Write
            };
            let vfd = open_vfs_redirect(state, &s, kind)?;
            state.fd_table.set(1, vfd.clone());
            state.fd_table.set(2, vfd);
            Ok(())
        }
        IoRedirect::HereDocument(fd_opt, heredoc) => {
            let fd_num = fd_opt.map(|n| n.max(0) as u32).unwrap_or(0);
            let mut text = if heredoc.requires_expansion {
                expand_heredoc(state, &heredoc.doc.value)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                heredoc.doc.value.clone()
            };
            if heredoc.remove_tabs {
                text = text
                    .split_inclusive('\n')
                    .map(|line| line.trim_start_matches('\t'))
                    .collect();
            }
            state
                .fd_table
                .set(fd_num, materialize_bytes_fd(text.into_bytes()));
            Ok(())
        }
        IoRedirect::HereString(fd_opt, word) => {
            let fd_num = fd_opt.map(|n| n.max(0) as u32).unwrap_or(0);
            let mut text = expand_word_to_string(state, word)
                .await
                .map_err(|e| e.to_string())?;
            text.push('\n');
            state
                .fd_table
                .set(fd_num, materialize_bytes_fd(text.into_bytes()));
            Ok(())
        }
    }
}

fn open_vfs_redirect(
    state: &ShellState,
    raw_target: &str,
    kind: IoFileRedirectKind,
) -> Result<VirtualFd, String> {
    let vfs_path = resolve_vfs_path(&state.cwd, raw_target).map_err(|e| e.to_string())?;
    let proc_info = state.proc_info();

    let is_dev_special = matches!(
        vfs_path.as_str(),
        "/dev/null" | "/dev/zero" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
    ) || vfs_path.as_str().starts_with("/dev/fd/");

    if !is_dev_special
        && matches!(kind, IoFileRedirectKind::Write)
        && state.options.noclobber
        && let Ok(meta) = state.vfs.stat_with_ctx(&proc_info, &vfs_path, true)
        && meta.file_type == FileType::File
    {
        return Err(format!("{raw_target}: cannot overwrite existing file"));
    }

    let flags = match kind {
        IoFileRedirectKind::Read => OpenFlags {
            read: true,
            ..Default::default()
        },
        IoFileRedirectKind::Write | IoFileRedirectKind::Clobber => OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o666,
            ..Default::default()
        },
        IoFileRedirectKind::Append => OpenFlags {
            write: true,
            create: true,
            append: true,
            mode: 0o666,
            ..Default::default()
        },
        IoFileRedirectKind::ReadAndWrite => OpenFlags {
            read: true,
            write: true,
            create: true,
            mode: 0o666,
            ..Default::default()
        },
        IoFileRedirectKind::DuplicateInput | IoFileRedirectKind::DuplicateOutput => OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o666,
            ..Default::default()
        },
    };

    let vfd = open_redirect_target(&state.vfs, &proc_info, &state.fd_table, &vfs_path, flags)
        .map_err(|e| format!("{raw_target}: {e}"))?;
    if matches!(
        kind,
        IoFileRedirectKind::Write | IoFileRedirectKind::Append | IoFileRedirectKind::Clobber
    ) && let Some(events) = &state.events
        && !is_dev_special
    {
        events.emit(RuntimeEvent::VfsChanged {
            path: vfs_path,
            kind: "write".to_owned(),
        });
    }
    Ok(vfd)
}

async fn spawn_process_substitution(
    state: &mut ShellState,
    kind: &ProcessSubstitutionKind,
    sub: &ast::SubshellCommand,
) -> Result<String, RuntimeError> {
    let (tx, rx) = bounded_pipe(32);
    let mut sub_state = state.fork_subshell("<(...)")?;
    let sub_pid = sub_state.current_pid;
    let parent_fd_num = match kind {
        ProcessSubstitutionKind::Read => {
            sub_state.fd_table.set(1, VirtualFd::PipeWriter(tx));
            state.fd_table.alloc(VirtualFd::PipeReader(rx))
        }
        ProcessSubstitutionKind::Write => {
            sub_state.fd_table.set(0, VirtualFd::PipeReader(rx));
            state.fd_table.alloc(VirtualFd::PipeWriter(tx))
        }
    };
    let list_owned = sub.list.clone();
    let sub_reg = Arc::clone(&sub_state.registry);
    let sub_guard = VirtualProcessGuard::new(Arc::clone(&sub_state.proc_table), sub_pid);
    tokio::spawn(crate::python_bridge::with_active_registry(
        sub_reg,
        async move {
            let code = match eval_compound_list(&mut sub_state, &list_owned).await {
                Ok((c, _)) => c,
                Err(_) => 1,
            };
            drop(sub_state.fd_table);
            sub_guard.finish(code);
        },
    ));
    Ok(format!("/dev/fd/{parent_fd_num}"))
}
