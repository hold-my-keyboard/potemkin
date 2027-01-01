use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use brush_parser::ParserOptions;
use brush_parser::ast::Word;
use brush_parser::word::{
    BraceExpression, BraceExpressionMember, BraceExpressionOrText, DoubleQuotedTextKind, Parameter,
    ParameterExpr, ParameterTestType, ParameterTransformOp, SpecialParameter, SubstringMatchKind,
    TildeExpr, WordPiece, WordPieceWithSource,
};

use crate::RuntimeError;
use crate::proc::{FdTable, VirtualFd, VirtualProcessGuard, bounded_pipe};
use crate::shell::eval::eval_script_in_state;
use crate::shell::glob::{
    PatChar, ReplaceMode, expand_vfs_glob, parse_pattern_str, replace_pattern, strip_prefix,
    strip_suffix,
};
use crate::shell::state::{ShellState, VarValue, lookup_username_home};

#[derive(Clone, Debug)]
enum ExpandedUnit {
    Quoted(String),
    UnquotedLiteral(String),
    UnquotedSplittable(String),
    WordBreak,
}

fn parser_opts(state: &ShellState) -> ParserOptions {
    ParserOptions {
        enable_extended_globbing: state.options.extglob,
        posix_mode: state.options.posix,
        sh_mode: false,
        tilde_expansion_at_word_start: true,
        tilde_expansion_after_colon: false,
        ..ParserOptions::default()
    }
}

/// Expand a word to zero or more fields (brace -> tilde/param/cmd/arith -> IFS split -> VFS glob).
pub fn expand_word_to_fields<'a>(
    state: &'a mut ShellState,
    word: &'a Word,
) -> Pin<Box<dyn Future<Output = Result<Vec<String>, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let brace_words = expand_braces(&word.value, &parser_opts(state))?;
        let mut all_fields = Vec::new();
        for bw in brace_words {
            let units = expand_raw_word_units(state, &bw, false).await?;
            let pat_fields = split_units_to_pattern_fields(units, &state.ifs());
            let proc_info = state.proc_info();
            for pf in pat_fields {
                let globbed =
                    expand_vfs_glob(&state.vfs, &proc_info, &state.cwd, &pf, &state.options);
                all_fields.extend(globbed);
            }
        }
        Ok(all_fields)
    })
}

/// Expand a word to a single string (no IFS word splitting and no pathname globbing).
pub fn expand_word_to_string<'a>(
    state: &'a mut ShellState,
    word: &'a Word,
) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let units = expand_raw_word_units(state, &word.value, false).await?;
        Ok(units_to_plain_string(&units))
    })
}

/// Expand a word preserving quoted vs unquoted [`PatChar`] markers (for `case` and `[[ == ]]`).
pub fn expand_word_to_pattern<'a>(
    state: &'a mut ShellState,
    word: &'a Word,
) -> Pin<Box<dyn Future<Output = Result<Vec<PatChar>, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let units = expand_raw_word_units(state, &word.value, false).await?;
        Ok(units_to_pattern_chars(&units))
    })
}

/// Expand a heredoc body (`<<`) when `requires_expansion` is true.
pub fn expand_heredoc<'a>(
    state: &'a mut ShellState,
    body: &'a str,
) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let opts = parser_opts(state);
        let pieces = brush_parser::word::parse_heredoc(body, &opts)
            .map_err(|e| RuntimeError::Io(std::io::Error::other(format!("heredoc parse: {e}"))))?;
        let units = eval_word_pieces(state, &pieces, true).await?;
        Ok(units_to_plain_string(&units))
    })
}

/// Expand a `var=value` assignment scalar word (enabling tilde expansion after `:`).
pub fn expand_assignment_scalar<'a>(
    state: &'a mut ShellState,
    raw: &'a str,
) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let mut opts = parser_opts(state);
        opts.tilde_expansion_after_colon = true;
        let pieces = brush_parser::word::parse(raw, &opts)
            .map_err(|e| RuntimeError::Io(std::io::Error::other(format!("word parse: {e}"))))?;
        let units = eval_word_pieces(state, &pieces, false).await?;
        Ok(units_to_plain_string(&units))
    })
}

/// Expand an arithmetic raw string (`$((...))` or `((...))`) for embedded `$var` / `$(...)`.
pub fn expand_arith_text<'a>(
    state: &'a mut ShellState,
    raw: &'a str,
) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let opts = parser_opts(state);
        let pieces =
            brush_parser::word::parse_double_quoted_text(raw, DoubleQuotedTextKind::HereDoc, &opts)
                .map_err(|e| {
                    RuntimeError::Io(std::io::Error::other(format!("arith word parse: {e}")))
                })?;
        let units = eval_word_pieces(state, &pieces, true).await?;
        Ok(units_to_plain_string(&units))
    })
}

fn expand_braces(word: &str, opts: &ParserOptions) -> Result<Vec<String>, RuntimeError> {
    let parsed = brush_parser::word::parse_brace_expansions(word, opts).unwrap_or(None);
    let Some(items) = parsed else {
        return Ok(vec![word.to_owned()]);
    };
    Ok(eval_brace_items(&items))
}

fn eval_brace_items(items: &[BraceExpressionOrText]) -> Vec<String> {
    let mut results = vec![String::new()];
    for item in items {
        let next_parts: Vec<String> = match item {
            BraceExpressionOrText::Text(t) => vec![t.clone()],
            BraceExpressionOrText::Expr(expr) => eval_brace_expr(expr),
        };
        let mut combined = Vec::with_capacity(results.len() * next_parts.len());
        for prefix in &results {
            for suffix in &next_parts {
                combined.push(format!("{prefix}{suffix}"));
            }
        }
        results = combined;
        if results.len() > 16_384 {
            results.truncate(16_384);
            break;
        }
    }
    results
}

fn eval_brace_expr(expr: &BraceExpression) -> Vec<String> {
    let mut out = Vec::new();
    for member in expr {
        match member {
            BraceExpressionMember::Child(children) => {
                out.extend(eval_brace_items(children));
            }
            BraceExpressionMember::NumberSequence {
                start,
                end,
                increment,
                zero_padded_width,
            } => {
                let step = increment.unsigned_abs().max(1) as i64;
                let mut cur = *start;
                let width = zero_padded_width.unwrap_or(0);
                if *start <= *end {
                    while cur <= *end && out.len() < 16_384 {
                        if width > 0 {
                            out.push(format!("{cur:0width$}"));
                        } else {
                            out.push(cur.to_string());
                        }
                        match cur.checked_add(step) {
                            Some(n) => cur = n,
                            None => break,
                        }
                    }
                } else {
                    while cur >= *end && out.len() < 16_384 {
                        if width > 0 {
                            out.push(format!("{cur:0width$}"));
                        } else {
                            out.push(cur.to_string());
                        }
                        match cur.checked_sub(step) {
                            Some(n) => cur = n,
                            None => break,
                        }
                    }
                }
            }
            BraceExpressionMember::CharSequence {
                start,
                end,
                increment,
            } => {
                let step = increment.unsigned_abs().max(1) as u32;
                let mut cur = *start as u32;
                let end_u = *end as u32;
                if cur <= end_u {
                    while cur <= end_u && out.len() < 16_384 {
                        if let Some(ch) = char::from_u32(cur) {
                            out.push(ch.to_string());
                        }
                        cur = cur.saturating_add(step);
                    }
                } else {
                    while cur >= end_u && out.len() < 16_384 {
                        if let Some(ch) = char::from_u32(cur) {
                            out.push(ch.to_string());
                        }
                        if cur < step {
                            break;
                        }
                        cur -= step;
                    }
                }
            }
        }
    }
    out
}

fn expand_raw_word_units<'a>(
    state: &'a mut ShellState,
    raw: &'a str,
    in_double_quotes: bool,
) -> Pin<Box<dyn Future<Output = Result<Vec<ExpandedUnit>, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let opts = parser_opts(state);
        let pieces = brush_parser::word::parse(raw, &opts)
            .map_err(|e| RuntimeError::Io(std::io::Error::other(format!("word parse: {e}"))))?;
        eval_word_pieces(state, &pieces, in_double_quotes).await
    })
}

fn eval_word_pieces<'a>(
    state: &'a mut ShellState,
    pieces: &'a [WordPieceWithSource],
    in_double_quotes: bool,
) -> Pin<Box<dyn Future<Output = Result<Vec<ExpandedUnit>, RuntimeError>> + Send + 'a>> {
    Box::pin(async move {
        let mut units = Vec::new();
        for piece in pieces {
            match &piece.piece {
                WordPiece::Text(t) => {
                    if in_double_quotes {
                        units.push(ExpandedUnit::Quoted(t.clone()));
                    } else {
                        units.push(ExpandedUnit::UnquotedLiteral(t.clone()));
                    }
                }
                WordPiece::SingleQuotedText(t) => {
                    units.push(ExpandedUnit::Quoted(t.clone()));
                }
                WordPiece::AnsiCQuotedText(t) => {
                    units.push(ExpandedUnit::Quoted(decode_ansi_c(t)));
                }
                WordPiece::EscapeSequence(esc) => {
                    let decoded = if esc == "\\\n" {
                        String::new()
                    } else if let Some(rest) = esc.strip_prefix('\\') {
                        rest.to_owned()
                    } else {
                        esc.clone()
                    };
                    if !decoded.is_empty() {
                        units.push(ExpandedUnit::Quoted(decoded));
                    }
                }
                WordPiece::DoubleQuotedSequence(inner)
                | WordPiece::GettextDoubleQuotedSequence(inner) => {
                    let inner_units = eval_word_pieces(state, inner, true).await?;
                    if inner_units.is_empty() {
                        let only_elidable_at = !inner.is_empty()
                            && inner.iter().all(|p| is_empty_eliding_at_piece(&p.piece));
                        if !only_elidable_at {
                            units.push(ExpandedUnit::Quoted(String::new()));
                        }
                    } else {
                        units.extend(inner_units);
                    }
                }
                WordPiece::TildeExpansion(tilde) => {
                    let expanded = eval_tilde(state, tilde);
                    units.push(ExpandedUnit::Quoted(expanded));
                }
                WordPiece::ParameterExpansion(expr) => {
                    let param_units = eval_parameter_expr(state, expr, in_double_quotes).await?;
                    units.extend(param_units);
                }
                WordPiece::CommandSubstitution(cmd_src)
                | WordPiece::BackquotedCommandSubstitution(cmd_src) => {
                    let out = eval_command_substitution(state, cmd_src).await?;
                    if in_double_quotes {
                        units.push(ExpandedUnit::Quoted(out));
                    } else {
                        units.push(ExpandedUnit::UnquotedSplittable(out));
                    }
                }
                WordPiece::ArithmeticExpression(arith_expr) => {
                    let expanded_text = expand_arith_text(state, &arith_expr.value).await?;
                    let parsed = brush_parser::arithmetic::parse(&expanded_text).map_err(|e| {
                        RuntimeError::Io(std::io::Error::other(format!("arithmetic syntax: {e}")))
                    })?;
                    let val = crate::shell::arith::eval_arith_expr(state, &parsed)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?;
                    if in_double_quotes {
                        units.push(ExpandedUnit::Quoted(val.to_string()));
                    } else {
                        units.push(ExpandedUnit::UnquotedSplittable(val.to_string()));
                    }
                }
            }
        }
        Ok(units)
    })
}

fn is_empty_eliding_at_piece(piece: &WordPiece) -> bool {
    match piece {
        WordPiece::ParameterExpansion(expr) => match expr {
            ParameterExpr::Parameter {
                parameter,
                indirect: false,
            }
            | ParameterExpr::Substring {
                parameter,
                indirect: false,
                ..
            } => matches!(
                parameter,
                Parameter::Special(SpecialParameter::AllPositionalParameters {
                    concatenate: false
                }) | Parameter::NamedWithAllIndices {
                    concatenate: false,
                    ..
                }
            ),
            ParameterExpr::VariableNames {
                concatenate: false, ..
            }
            | ParameterExpr::MemberKeys {
                concatenate: false, ..
            } => true,
            _ => false,
        },
        _ => false,
    }
}

fn eval_tilde(state: &ShellState, tilde: &TildeExpr) -> String {
    match tilde {
        TildeExpr::Home => state.home_dir().as_str().to_owned(),
        TildeExpr::UserHome(user) => {
            if user.is_empty() {
                state.home_dir().as_str().to_owned()
            } else if let Some(home) = lookup_username_home(&state.vfs, &state.proc_info(), user) {
                home.as_str().to_owned()
            } else {
                format!("~{user}")
            }
        }
        TildeExpr::WorkingDir => state.cwd.as_str().to_owned(),
        TildeExpr::OldWorkingDir => state
            .old_pwd
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_else(|| "~-".to_owned()),
        TildeExpr::NthDirFromTopOfDirStack { n, .. } => state
            .dir_stack
            .get(*n)
            .map(|p| p.as_str().to_owned())
            .unwrap_or_else(|| format!("~+{n}")),
        TildeExpr::NthDirFromBottomOfDirStack { n } => state
            .dir_stack
            .iter()
            .rev()
            .nth(*n)
            .map(|p| p.as_str().to_owned())
            .unwrap_or_else(|| format!("~-{n}")),
    }
}

async fn eval_command_substitution(
    state: &mut ShellState,
    script: &str,
) -> Result<String, RuntimeError> {
    let mut sub_state = state.fork_subshell("$(...)")?;
    let sub_pid = sub_state.current_pid;
    let sub_guard = VirtualProcessGuard::new(Arc::clone(&sub_state.proc_table), sub_pid);

    let (pipe_tx, pipe_rx) = bounded_pipe(32);
    let mut sub_fds = FdTable::new();
    if let Some(in_fd) = state.fd_table.get(0).cloned() {
        sub_fds.set(0, in_fd);
    }
    sub_fds.set(1, VirtualFd::PipeWriter(pipe_tx));
    if let Some(err_fd) = state.fd_table.get(2).cloned() {
        sub_fds.set(2, err_fd);
    }
    sub_state.fd_table = sub_fds;

    let max_bytes = state.limits.max_output_bytes;
    let drain_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        while let Some(chunk) = pipe_rx.read().await {
            match max_bytes {
                Some(cap) => {
                    let remaining = cap.saturating_sub(buf.len());
                    if remaining > 0 {
                        let take = chunk.len().min(remaining);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
                None => buf.extend_from_slice(&chunk),
            }
        }
        buf
    });

    let script_owned = script.to_owned();
    let res = eval_script_in_state(&mut sub_state, &script_owned).await;
    drop(sub_state.fd_table);
    sub_guard.finish(res.as_ref().copied().unwrap_or(1));

    let captured = drain_task.await.unwrap_or_default();
    let code = res?;
    state.last_status = code;
    state.cmd_sub_status = Some(code);

    let mut text = String::from_utf8_lossy(&captured).into_owned();
    while text.ends_with('\n') {
        text.pop();
    }
    Ok(text)
}

async fn eval_parameter_expr(
    state: &mut ShellState,
    expr: &ParameterExpr,
    in_double_quotes: bool,
) -> Result<Vec<ExpandedUnit>, RuntimeError> {
    match expr {
        ParameterExpr::Parameter {
            parameter,
            indirect,
        } => {
            if !*indirect && is_multi_element_param(parameter) {
                return Ok(expand_multi_element_param(
                    state,
                    parameter,
                    in_double_quotes,
                ));
            }
            let val = resolve_param_value(state, parameter, *indirect)?;
            match val {
                Some(s) => Ok(vec![wrap_unit(s, in_double_quotes)]),
                None => {
                    if state.options.nounset {
                        return Err(RuntimeError::Io(std::io::Error::other(format!(
                            "{parameter}: unbound variable"
                        ))));
                    }
                    Ok(Vec::new())
                }
            }
        }
        ParameterExpr::UseDefaultValues {
            parameter,
            indirect,
            test_type,
            default_value,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?;
            if is_param_present(&val, test_type) {
                Ok(vec![wrap_unit(val.unwrap_or_default(), in_double_quotes)])
            } else {
                let def =
                    expand_param_word(state, default_value.as_deref(), in_double_quotes).await?;
                Ok(def)
            }
        }
        ParameterExpr::AssignDefaultValues {
            parameter,
            indirect,
            test_type,
            default_value,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?;
            if is_param_present(&val, test_type) {
                Ok(vec![wrap_unit(val.unwrap_or_default(), in_double_quotes)])
            } else {
                let def_units =
                    expand_param_word(state, default_value.as_deref(), in_double_quotes).await?;
                let def_str = units_to_plain_string(&def_units);
                if let Parameter::Named(name) = parameter {
                    let target = if *indirect {
                        state.get_var(name).unwrap_or_else(|| name.clone())
                    } else {
                        name.clone()
                    };
                    state
                        .set_scalar(&target, def_str.clone())
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?;
                }
                Ok(vec![wrap_unit(def_str, in_double_quotes)])
            }
        }
        ParameterExpr::IndicateErrorIfNullOrUnset {
            parameter,
            indirect,
            test_type,
            error_message,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?;
            if is_param_present(&val, test_type) {
                Ok(vec![wrap_unit(val.unwrap_or_default(), in_double_quotes)])
            } else {
                let msg_units =
                    expand_param_word(state, error_message.as_deref(), in_double_quotes).await?;
                let msg = units_to_plain_string(&msg_units);
                let final_msg = if msg.is_empty() {
                    "parameter null or not set".to_owned()
                } else {
                    msg
                };
                Err(RuntimeError::Io(std::io::Error::other(format!(
                    "{parameter}: {final_msg}"
                ))))
            }
        }
        ParameterExpr::UseAlternativeValue {
            parameter,
            indirect,
            test_type,
            alternative_value,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?;
            if is_param_present(&val, test_type) {
                expand_param_word(state, alternative_value.as_deref(), in_double_quotes).await
            } else {
                Ok(Vec::new())
            }
        }
        ParameterExpr::ParameterLength {
            parameter,
            indirect,
        } => {
            if !*indirect && let Some(count) = multi_element_len(state, parameter) {
                return Ok(vec![wrap_unit(count.to_string(), in_double_quotes)]);
            }
            let val = resolve_param_value(state, parameter, *indirect)?;
            if val.is_none() && state.options.nounset {
                return Err(RuntimeError::Io(std::io::Error::other(format!(
                    "{parameter}: unbound variable"
                ))));
            }
            let len = val.unwrap_or_default().chars().count();
            Ok(vec![wrap_unit(len.to_string(), in_double_quotes)])
        }
        ParameterExpr::RemoveSmallestPrefixPattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = strip_prefix(&val, &pat, false, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::RemoveLargestPrefixPattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = strip_prefix(&val, &pat, true, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::RemoveSmallestSuffixPattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = strip_suffix(&val, &pat, false, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::RemoveLargestSuffixPattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = strip_suffix(&val, &pat, true, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::ReplaceSubstring {
            parameter,
            indirect,
            pattern,
            replacement,
            match_kind,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, Some(pattern.as_str())).await?;
            let rep_units = expand_param_word(state, replacement.as_deref(), true).await?;
            let rep = units_to_plain_string(&rep_units);
            let mode = match match_kind {
                SubstringMatchKind::FirstOccurrence => ReplaceMode::First,
                SubstringMatchKind::Anywhere => ReplaceMode::All,
                SubstringMatchKind::Prefix => ReplaceMode::Prefix,
                SubstringMatchKind::Suffix => ReplaceMode::Suffix,
            };
            let out = replace_pattern(&val, &pat, &rep, mode, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::Substring {
            parameter,
            indirect,
            offset,
            length,
        } => {
            let off_raw = expand_arith_text(state, &offset.value).await?;
            let off_expr = brush_parser::arithmetic::parse(&off_raw)
                .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
            let off_val = crate::shell::arith::eval_arith_expr(state, &off_expr)
                .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?;
            let len_val = if let Some(len_expr_raw) = length {
                let lr = expand_arith_text(state, &len_expr_raw.value).await?;
                let le = brush_parser::arithmetic::parse(&lr)
                    .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                Some(
                    crate::shell::arith::eval_arith_expr(state, &le)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?,
                )
            } else {
                None
            };

            if !*indirect && is_multi_element_param(parameter) {
                let items = collect_multi_elements(state, parameter);
                let total = items.len() as i64;
                let start = if off_val < 0 {
                    (total + off_val).max(0) as usize
                } else {
                    (off_val as usize).min(items.len())
                };
                let slice: Vec<String> = match len_val {
                    Some(l) if l < 0 => Vec::new(),
                    Some(l) => items.into_iter().skip(start).take(l as usize).collect(),
                    None => items.into_iter().skip(start).collect(),
                };
                return Ok(emit_multi_list(
                    slice,
                    is_concatenated(parameter),
                    state.ifs(),
                    in_double_quotes,
                ));
            }

            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let chars: Vec<char> = val.chars().collect();
            let total = chars.len() as i64;
            let start = if off_val < 0 {
                (total + off_val).max(0) as usize
            } else {
                (off_val as usize).min(chars.len())
            };
            let end = match len_val {
                Some(l) if l < 0 => ((total + l).max(start as i64)) as usize,
                Some(l) => start.saturating_add(l as usize).min(chars.len()),
                None => chars.len(),
            };
            let sub: String = if start <= end {
                chars[start..end].iter().collect()
            } else {
                String::new()
            };
            Ok(vec![wrap_unit(sub, in_double_quotes)])
        }
        ParameterExpr::UppercaseFirstChar {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = change_case(&val, true, false, &pat, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::UppercasePattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = change_case(&val, true, true, &pat, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::LowercaseFirstChar {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = change_case(&val, false, false, &pat, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::LowercasePattern {
            parameter,
            indirect,
            pattern,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let pat = expand_param_pattern(state, pattern.as_deref()).await?;
            let out = change_case(&val, false, true, &pat, state.options.extglob);
            Ok(vec![wrap_unit(out, in_double_quotes)])
        }
        ParameterExpr::VariableNames {
            prefix,
            concatenate,
        } => {
            let names: Vec<String> = state
                .vars
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            Ok(emit_multi_list(
                names,
                *concatenate,
                state.ifs(),
                in_double_quotes,
            ))
        }
        ParameterExpr::MemberKeys {
            variable_name,
            concatenate,
        } => {
            let keys: Vec<String> = match state.vars.get(variable_name).map(|v| &v.value) {
                Some(VarValue::IndexedArray(map)) => map.keys().map(usize::to_string).collect(),
                Some(VarValue::AssocArray(map)) => map.keys().cloned().collect(),
                Some(VarValue::Scalar(_)) => vec!["0".to_owned()],
                None => Vec::new(),
            };
            Ok(emit_multi_list(
                keys,
                *concatenate,
                state.ifs(),
                in_double_quotes,
            ))
        }
        ParameterExpr::Transform {
            parameter,
            indirect,
            op,
        } => {
            let val = resolve_param_value(state, parameter, *indirect)?.unwrap_or_default();
            let transformed = match op {
                ParameterTransformOp::ToUpperCase => val.to_uppercase(),
                ParameterTransformOp::ToLowerCase => val.to_lowercase(),
                ParameterTransformOp::CapitalizeInitial => {
                    let mut chars = val.chars();
                    match chars.next() {
                        Some(first) => {
                            let rest: String = chars.collect();
                            format!("{}{}", first.to_uppercase(), rest.to_lowercase())
                        }
                        None => String::new(),
                    }
                }
                ParameterTransformOp::Quoted => shell_quote(&val),
                ParameterTransformOp::ExpandEscapeSequences => decode_ansi_c(&val),
                ParameterTransformOp::ToAttributeFlags => {
                    if let Parameter::Named(n) = parameter
                        && let Some(var) = state.peek_var(n)
                    {
                        let mut f = String::new();
                        if matches!(var.value, VarValue::IndexedArray(_)) {
                            f.push('a');
                        }
                        if matches!(var.value, VarValue::AssocArray(_)) {
                            f.push('A');
                        }
                        if var.integer {
                            f.push('i');
                        }
                        if var.nameref {
                            f.push('n');
                        }
                        if var.readonly {
                            f.push('r');
                        }
                        if var.exported {
                            f.push('x');
                        }
                        f
                    } else {
                        String::new()
                    }
                }
                _ => val,
            };
            Ok(vec![wrap_unit(transformed, in_double_quotes)])
        }
    }
}

fn change_case(text: &str, upper: bool, all: bool, pattern: &[PatChar], extglob: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, c) in text.char_indices() {
        let should_consider = all || idx == 0;
        let matches = if should_consider {
            if pattern.is_empty() {
                true
            } else {
                let s = c.to_string();
                crate::shell::glob::match_pattern(pattern, &s, extglob, false)
            }
        } else {
            false
        };
        if matches {
            if upper {
                for uc in c.to_uppercase() {
                    out.push(uc);
                }
            } else {
                for lc in c.to_lowercase() {
                    out.push(lc);
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn wrap_unit(s: String, in_double_quotes: bool) -> ExpandedUnit {
    if in_double_quotes {
        ExpandedUnit::Quoted(s)
    } else {
        ExpandedUnit::UnquotedSplittable(s)
    }
}

fn is_param_present(val: &Option<String>, test_type: &ParameterTestType) -> bool {
    match test_type {
        ParameterTestType::Unset => val.is_some(),
        ParameterTestType::UnsetOrNull => val.as_ref().is_some_and(|s| !s.is_empty()),
    }
}

async fn expand_param_word(
    state: &mut ShellState,
    word_opt: Option<&str>,
    in_double_quotes: bool,
) -> Result<Vec<ExpandedUnit>, RuntimeError> {
    let Some(w) = word_opt else {
        return Ok(Vec::new());
    };
    let opts = parser_opts(state);
    if in_double_quotes {
        let pieces = brush_parser::word::parse_double_quoted_text(
            w,
            DoubleQuotedTextKind::WordInDoubleQuotes,
            &opts,
        )
        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
        eval_word_pieces(state, &pieces, true).await
    } else {
        expand_raw_word_units(state, w, false).await
    }
}

async fn expand_param_pattern(
    state: &mut ShellState,
    pat_opt: Option<&str>,
) -> Result<Vec<PatChar>, RuntimeError> {
    let Some(p) = pat_opt else {
        return Ok(Vec::new());
    };
    let units = expand_raw_word_units(state, p, false).await?;
    Ok(units_to_pattern_chars(&units))
}

fn is_multi_element_param(param: &Parameter) -> bool {
    matches!(
        param,
        Parameter::Special(SpecialParameter::AllPositionalParameters { .. })
            | Parameter::NamedWithAllIndices { .. }
    )
}

fn is_concatenated(param: &Parameter) -> bool {
    match param {
        Parameter::Special(SpecialParameter::AllPositionalParameters { concatenate })
        | Parameter::NamedWithAllIndices { concatenate, .. } => *concatenate,
        _ => false,
    }
}

fn multi_element_len(state: &ShellState, param: &Parameter) -> Option<usize> {
    match param {
        Parameter::Special(SpecialParameter::AllPositionalParameters { .. }) => {
            Some(state.positional_args.len())
        }
        Parameter::NamedWithAllIndices { name, .. } => {
            let resolved = state.resolve_nameref(name);
            Some(match state.vars.get(&resolved).map(|v| &v.value) {
                Some(VarValue::IndexedArray(map)) => map.len(),
                Some(VarValue::AssocArray(map)) => map.len(),
                Some(VarValue::Scalar(_)) => 1,
                None => 0,
            })
        }
        _ => None,
    }
}

fn collect_multi_elements(state: &ShellState, param: &Parameter) -> Vec<String> {
    match param {
        Parameter::Special(SpecialParameter::AllPositionalParameters { .. }) => {
            state.positional_args.clone()
        }
        Parameter::NamedWithAllIndices { name, .. } => {
            let resolved = state.resolve_nameref(name);
            match state.vars.get(&resolved).map(|v| &v.value) {
                Some(VarValue::IndexedArray(map)) => map.values().cloned().collect(),
                Some(VarValue::AssocArray(map)) => map.values().cloned().collect(),
                Some(VarValue::Scalar(s)) => vec![s.clone()],
                None => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

fn expand_multi_element_param(
    state: &ShellState,
    param: &Parameter,
    in_double_quotes: bool,
) -> Vec<ExpandedUnit> {
    let items = collect_multi_elements(state, param);
    emit_multi_list(items, is_concatenated(param), state.ifs(), in_double_quotes)
}

fn emit_multi_list(
    items: Vec<String>,
    concatenate: bool,
    ifs: String,
    in_double_quotes: bool,
) -> Vec<ExpandedUnit> {
    if items.is_empty() {
        return Vec::new();
    }
    if in_double_quotes {
        if concatenate {
            let sep = ifs
                .chars()
                .next()
                .map(|c| c.to_string())
                .unwrap_or_default();
            vec![ExpandedUnit::Quoted(items.join(&sep))]
        } else {
            let mut out = Vec::new();
            for (i, item) in items.into_iter().enumerate() {
                if i > 0 {
                    out.push(ExpandedUnit::WordBreak);
                }
                out.push(ExpandedUnit::Quoted(item));
            }
            out
        }
    } else {
        let mut out = Vec::new();
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                out.push(ExpandedUnit::WordBreak);
            }
            out.push(ExpandedUnit::UnquotedSplittable(item));
        }
        out
    }
}

fn resolve_param_value(
    state: &mut ShellState,
    param: &Parameter,
    indirect: bool,
) -> Result<Option<String>, RuntimeError> {
    let direct = resolve_direct_param(state, param)?;
    if !indirect {
        return Ok(direct);
    }
    let Some(target_name) = direct else {
        return Ok(None);
    };
    let parsed = brush_parser::word::parse_parameter(&target_name, &parser_opts(state))
        .map_err(|e| RuntimeError::Io(std::io::Error::other(format!("indirect param: {e}"))))?;
    resolve_direct_param(state, &parsed)
}

fn resolve_direct_param(
    state: &mut ShellState,
    param: &Parameter,
) -> Result<Option<String>, RuntimeError> {
    match param {
        Parameter::Positional(n) => {
            if *n == 0 {
                Ok(Some(state.arg0.clone()))
            } else {
                Ok(state.positional_args.get((*n - 1) as usize).cloned())
            }
        }
        Parameter::Special(sp) => match sp {
            SpecialParameter::ShellName => Ok(Some(state.arg0.clone())),
            SpecialParameter::PositionalParameterCount => {
                Ok(Some(state.positional_args.len().to_string()))
            }
            SpecialParameter::LastExitStatus => Ok(Some(state.last_status.to_string())),
            SpecialParameter::CurrentOptionFlags => Ok(Some(state.options.flags_string())),
            SpecialParameter::ProcessId => Ok(Some(state.root_pid.to_string())),
            SpecialParameter::LastBackgroundProcessId => {
                Ok(state.last_bg_pid.map(|p| p.to_string()))
            }
            SpecialParameter::AllPositionalParameters { concatenate } => {
                if state.positional_args.is_empty() {
                    Ok(None)
                } else {
                    let sep = if *concatenate {
                        state
                            .ifs()
                            .chars()
                            .next()
                            .map(|c| c.to_string())
                            .unwrap_or_default()
                    } else {
                        " ".to_owned()
                    };
                    Ok(Some(state.positional_args.join(&sep)))
                }
            }
        },
        Parameter::Named(name) => Ok(state.get_var(name)),
        Parameter::NamedWithIndex { name, index } => {
            let resolved = state.resolve_nameref(name);
            let var_opt = state.peek_var(&resolved);
            let Some(var) = var_opt else {
                return Ok(None);
            };
            match var.value {
                VarValue::AssocArray(map) => {
                    let unquoted = if (index.starts_with('"')
                        && index.ends_with('"')
                        && index.len() >= 2)
                        || (index.starts_with('\'') && index.ends_with('\'') && index.len() >= 2)
                    {
                        &index[1..index.len() - 1]
                    } else {
                        index.as_str()
                    };
                    Ok(map
                        .get(unquoted)
                        .cloned()
                        .or_else(|| map.get(index).cloned()))
                }
                VarValue::IndexedArray(map) => {
                    let expr = brush_parser::arithmetic::parse(index)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                    let idx = crate::shell::arith::eval_arith_expr(state, &expr)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?;
                    if idx < 0 {
                        let max_k = map.keys().max().copied().unwrap_or(0);
                        let pos = (max_k as i64 + 1 + idx).max(0) as usize;
                        Ok(map.get(&pos).cloned())
                    } else {
                        Ok(map.get(&(idx as usize)).cloned())
                    }
                }
                VarValue::Scalar(s) => {
                    let expr = brush_parser::arithmetic::parse(index)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;
                    let idx = crate::shell::arith::eval_arith_expr(state, &expr)
                        .map_err(|e| RuntimeError::Io(std::io::Error::other(e)))?;
                    if idx == 0 { Ok(Some(s)) } else { Ok(None) }
                }
            }
        }
        Parameter::NamedWithAllIndices { name, concatenate } => {
            let items = collect_multi_elements(
                state,
                &Parameter::NamedWithAllIndices {
                    name: name.clone(),
                    concatenate: *concatenate,
                },
            );
            if items.is_empty() {
                Ok(None)
            } else {
                let sep = if *concatenate {
                    state
                        .ifs()
                        .chars()
                        .next()
                        .map(|c| c.to_string())
                        .unwrap_or_default()
                } else {
                    " ".to_owned()
                };
                Ok(Some(items.join(&sep)))
            }
        }
    }
}

fn units_to_plain_string(units: &[ExpandedUnit]) -> String {
    let mut out = String::new();
    for u in units {
        match u {
            ExpandedUnit::Quoted(s)
            | ExpandedUnit::UnquotedLiteral(s)
            | ExpandedUnit::UnquotedSplittable(s) => out.push_str(s),
            ExpandedUnit::WordBreak => out.push(' '),
        }
    }
    out
}

fn units_to_pattern_chars(units: &[ExpandedUnit]) -> Vec<PatChar> {
    let mut out = Vec::new();
    for u in units {
        match u {
            ExpandedUnit::Quoted(s) => {
                for ch in s.chars() {
                    out.push(PatChar { ch, quoted: true });
                }
            }
            ExpandedUnit::UnquotedLiteral(s) => {
                // Convert `\` escapes inside literal pattern segments cleanly
                out.extend(parse_pattern_str(s));
            }
            ExpandedUnit::UnquotedSplittable(s) => {
                for ch in s.chars() {
                    out.push(PatChar { ch, quoted: false });
                }
            }
            ExpandedUnit::WordBreak => out.push(PatChar {
                ch: ' ',
                quoted: false,
            }),
        }
    }
    out
}

fn split_units_to_pattern_fields(units: Vec<ExpandedUnit>, ifs: &str) -> Vec<Vec<PatChar>> {
    let mut fields: Vec<Vec<PatChar>> = Vec::new();
    let mut cur: Option<Vec<PatChar>> = None;

    for u in units {
        match u {
            ExpandedUnit::WordBreak => {
                if let Some(f) = cur.take() {
                    fields.push(f);
                }
            }
            ExpandedUnit::Quoted(s) => {
                let target = cur.get_or_insert_with(Vec::new);
                for ch in s.chars() {
                    target.push(PatChar { ch, quoted: true });
                }
            }
            ExpandedUnit::UnquotedLiteral(s) => {
                let target = cur.get_or_insert_with(Vec::new);
                for ch in s.chars() {
                    target.push(PatChar { ch, quoted: false });
                }
            }
            ExpandedUnit::UnquotedSplittable(s) => {
                if ifs.is_empty() {
                    if !s.is_empty() {
                        let target = cur.get_or_insert_with(Vec::new);
                        for ch in s.chars() {
                            target.push(PatChar { ch, quoted: false });
                        }
                    }
                    continue;
                }
                let is_ifs_ws = |c: char| (c == ' ' || c == '\t' || c == '\n') && ifs.contains(c);
                let is_ifs_nonws = |c: char| !is_ifs_ws(c) && ifs.contains(c);

                let chars: Vec<char> = s.chars().collect();
                let mut i = 0;
                while i < chars.len() {
                    let c = chars[i];
                    if is_ifs_ws(c) {
                        if let Some(f) = cur.take()
                            && !f.is_empty()
                        {
                            fields.push(f);
                        } else if cur.as_ref().is_some_and(|f| !f.is_empty()) {
                            // handled above
                        }
                        while i < chars.len() && is_ifs_ws(chars[i]) {
                            i += 1;
                        }
                        if i < chars.len() && is_ifs_nonws(chars[i]) {
                            // IFS whitespace followed by non-whitespace delimiter acts as one sep
                            if let Some(f) = cur.take() {
                                fields.push(f);
                            }
                            i += 1;
                            while i < chars.len() && is_ifs_ws(chars[i]) {
                                i += 1;
                            }
                            if i < chars.len() {
                                cur = Some(Vec::new());
                            }
                        }
                    } else if is_ifs_nonws(c) {
                        fields.push(cur.take().unwrap_or_default());
                        i += 1;
                        while i < chars.len() && is_ifs_ws(chars[i]) {
                            i += 1;
                        }
                        if i < chars.len() {
                            cur = Some(Vec::new());
                        }
                    } else {
                        let target = cur.get_or_insert_with(Vec::new);
                        target.push(PatChar {
                            ch: c,
                            quoted: false,
                        });
                        i += 1;
                    }
                }
            }
        }
    }

    if let Some(f) = cur {
        fields.push(f);
    }
    fields
}

/// Split a string by `IFS` for the `read` builtin (`max_fields` keeps remainder in final field).
pub fn split_ifs_for_read(line: &str, ifs: &str, max_fields: usize) -> Vec<String> {
    if max_fields == 0 {
        return Vec::new();
    }
    if ifs.is_empty() {
        return vec![line.to_owned()];
    }
    let is_ws = |c: char| (c == ' ' || c == '\t' || c == '\n') && ifs.contains(c);
    let is_nonws = |c: char| !is_ws(c) && ifs.contains(c);

    let trimmed = line.trim_start_matches(is_ws).trim_end_matches(is_ws);
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if out.len() + 1 == max_fields {
            let rem: String = chars[i..].iter().collect();
            out.push(rem.trim_end_matches(is_ws).to_owned());
            return out;
        }
        let mut field = String::new();
        while i < chars.len() && !ifs.contains(chars[i]) {
            field.push(chars[i]);
            i += 1;
        }
        out.push(field);
        if i >= chars.len() {
            break;
        }
        while i < chars.len() && is_ws(chars[i]) {
            i += 1;
        }
        if i < chars.len() && is_nonws(chars[i]) {
            i += 1;
            while i < chars.len() && is_ws(chars[i]) {
                i += 1;
            }
        }
    }
    out
}

/// Decode ANSI-C `$'...'` escape sequences.
pub fn decode_ansi_c(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('a') => out.push('\x07'),
            Some('b') => out.push('\x08'),
            Some('e' | 'E') => out.push('\x1b'),
            Some('f') => out.push('\x0c'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('v') => out.push('\x0b'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('?') => out.push('?'),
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
                if let Ok(b) = u8::from_str_radix(&hex, 16) {
                    out.push(b as char);
                } else {
                    out.push_str("\\x");
                    out.push_str(&hex);
                }
            }
            Some('u') => {
                let mut hex = String::new();
                for _ in 0..4 {
                    if let Some(&d) = chars.peek()
                        && d.is_ascii_hexdigit()
                    {
                        hex.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            Some('U') => {
                let mut hex = String::new();
                for _ in 0..8 {
                    if let Some(&d) = chars.peek()
                        && d.is_ascii_hexdigit()
                    {
                        hex.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            Some('c') => {
                if let Some(ctrl) = chars.next() {
                    let b = (ctrl as u8) & 0x1f;
                    out.push(b as char);
                }
            }
            Some(d) if ('0'..='7').contains(&d) => {
                let mut oct = String::new();
                oct.push(d);
                for _ in 0..2 {
                    if let Some(&nd) = chars.peek()
                        && ('0'..='7').contains(&nd)
                    {
                        oct.push(nd);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if let Ok(b) = u8::from_str_radix(&oct, 8) {
                    out.push(b as char);
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_owned();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '='))
    {
        return s.to_owned();
    }
    let mut out = String::from("'");
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn ansi_c_and_brace_expansion() {
        assert_eq!(decode_ansi_c(r"a\nb\tc\x41\102"), "a\nb\tcAB");
        assert_eq!(
            eval_brace_items(
                &brush_parser::word::parse_brace_expansions(
                    "f{a,b}{1..3}",
                    &ParserOptions::default()
                )
                .expect("ok")
                .expect("some")
            ),
            vec!["fa1", "fa2", "fa3", "fb1", "fb2", "fb3"]
        );
    }

    #[test]
    fn ifs_read_splitting() {
        assert_eq!(
            split_ifs_for_read("  one   two three four  ", " \t\n", 3),
            vec!["one", "two", "three four"]
        );
        assert_eq!(
            split_ifs_for_read("a:b::c", ":", 4),
            vec!["a", "b", "", "c"]
        );
    }
}
