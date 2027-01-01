use potemkin_vfs::{FileType, ProcessContextInfo, VfsPath, VirtualRoot};

use crate::shell::state::{ShellOptions, resolve_vfs_path};

/// Single character in an intermediate glob/pattern string, tracking whether it was quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatChar {
    pub ch: char,
    pub quoted: bool,
}

/// Pure-Rust shell glob/extglob pattern matching.
pub fn match_pattern(pattern: &[PatChar], text: &str, extglob: bool, nocase: bool) -> bool {
    let chars: Vec<char> = text.chars().collect();
    match_pat_slice(pattern, &chars, extglob, nocase)
}

/// Convenience helper for matching an unquoted pattern string (where `\` escapes the next char).
#[cfg(test)]
pub(crate) fn match_pattern_str(pattern: &str, text: &str, extglob: bool, nocase: bool) -> bool {
    let parsed = parse_pattern_str(pattern);
    match_pattern(&parsed, text, extglob, nocase)
}

/// Parse a raw pattern string into [`PatChar`]s, interpreting `\` as quoting the following char.
pub fn parse_pattern_str(pattern: &str) -> Vec<PatChar> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(PatChar {
                    ch: next,
                    quoted: true,
                });
            } else {
                out.push(PatChar {
                    ch: '\\',
                    quoted: true,
                });
            }
        } else {
            out.push(PatChar {
                ch: c,
                quoted: false,
            });
        }
    }
    out
}

/// Unquote a [`PatChar`] sequence into a plain string.
pub fn unquote_pattern(pattern: &[PatChar]) -> String {
    pattern.iter().map(|p| p.ch).collect()
}

/// Check whether a [`PatChar`] sequence contains any unquoted glob metacharacters.
pub fn has_glob_meta(pattern: &[PatChar], extglob: bool) -> bool {
    let mut i = 0;
    while i < pattern.len() {
        let pc = pattern[i];
        if !pc.quoted {
            match pc.ch {
                '*' | '?' => return true,
                '[' => {
                    if find_bracket_end(pattern, i).is_some() {
                        return true;
                    }
                }
                '@' | '+' | '!'
                    if extglob
                        && i + 1 < pattern.len()
                        && !pattern[i + 1].quoted
                        && pattern[i + 1].ch == '('
                        && find_matching_paren(pattern, i + 1).is_some() =>
                {
                    return true;
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

/// Strip shortest or longest matching prefix (`#` / `##`) from `text`.
pub fn strip_prefix(text: &str, pattern: &[PatChar], longest: bool, extglob: bool) -> String {
    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());
    if longest {
        boundaries.reverse();
    }
    for b in boundaries {
        if match_pattern(pattern, &text[..b], extglob, false) {
            return text[b..].to_owned();
        }
    }
    text.to_owned()
}

/// Strip shortest or longest matching suffix (`%` / `%%`) from `text`.
pub fn strip_suffix(text: &str, pattern: &[PatChar], longest: bool, extglob: bool) -> String {
    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());
    if !longest {
        boundaries.reverse();
    }
    for b in boundaries {
        if match_pattern(pattern, &text[b..], extglob, false) {
            return text[..b].to_owned();
        }
    }
    text.to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplaceMode {
    First,
    All,
    Prefix,
    Suffix,
}

/// Perform `${var/pat/rep}` style pattern replacement.
pub fn replace_pattern(
    text: &str,
    pattern: &[PatChar],
    replacement: &str,
    mode: ReplaceMode,
    extglob: bool,
) -> String {
    if pattern.is_empty() {
        return text.to_owned();
    }
    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());

    match mode {
        ReplaceMode::Prefix => {
            for &end in boundaries.iter().rev() {
                if match_pattern(pattern, &text[..end], extglob, false) {
                    return format!("{replacement}{}", &text[end..]);
                }
            }
            text.to_owned()
        }
        ReplaceMode::Suffix => {
            for &start in &boundaries {
                if match_pattern(pattern, &text[start..], extglob, false) {
                    return format!("{}{replacement}", &text[..start]);
                }
            }
            text.to_owned()
        }
        ReplaceMode::First => {
            for i in 0..boundaries.len() {
                let start = boundaries[i];
                for &end in boundaries[i..].iter().rev() {
                    if end > start && match_pattern(pattern, &text[start..end], extglob, false) {
                        return format!("{}{replacement}{}", &text[..start], &text[end..]);
                    }
                }
                if match_pattern(pattern, "", extglob, false) {
                    return format!("{}{replacement}{}", &text[..start], &text[start..]);
                }
            }
            text.to_owned()
        }
        ReplaceMode::All => {
            let mut out = String::new();
            let mut idx = 0;
            while idx < boundaries.len() {
                let start = boundaries[idx];
                let mut matched_end = None;
                for &end in boundaries[idx..].iter().rev() {
                    if end > start && match_pattern(pattern, &text[start..end], extglob, false) {
                        matched_end = Some(end);
                        break;
                    }
                }
                if let Some(end) = matched_end {
                    out.push_str(replacement);
                    idx = boundaries
                        .iter()
                        .position(|&b| b == end)
                        .unwrap_or(boundaries.len());
                } else if start < text.len() {
                    let next_start = boundaries[idx + 1];
                    out.push_str(&text[start..next_start]);
                    idx += 1;
                } else {
                    break;
                }
            }
            out
        }
    }
}

/// Expand a VFS pathname glob pattern strictly against [`VirtualRoot`].
pub fn expand_vfs_glob(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    cwd: &VfsPath,
    pattern: &[PatChar],
    opts: &ShellOptions,
) -> Vec<String> {
    if opts.noglob || !has_glob_meta(pattern, opts.extglob) {
        return vec![unquote_pattern(pattern)];
    }

    let is_abs = pattern.first().is_some_and(|p| !p.quoted && p.ch == '/');
    let trailing_slash =
        pattern.len() > 1 && pattern.last().is_some_and(|p| !p.quoted && p.ch == '/');

    // Split on unquoted `/`.
    let mut segments: Vec<Vec<PatChar>> = Vec::new();
    let mut cur = Vec::new();
    for &pc in pattern {
        if !pc.quoted && pc.ch == '/' {
            if !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(pc);
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }

    if segments.is_empty() {
        return vec![if is_abs {
            "/".to_owned()
        } else {
            String::new()
        }];
    }

    let mut results = Vec::new();
    let start_vfs = if is_abs { VfsPath::root() } else { cwd.clone() };
    let start_prefix = if is_abs {
        "/".to_owned()
    } else {
        String::new()
    };

    glob_walk(
        vfs,
        proc_info,
        &start_vfs,
        &start_prefix,
        &segments,
        0,
        trailing_slash,
        opts,
        &mut results,
    );

    results.sort();
    results.dedup();

    if results.is_empty() {
        if opts.nullglob {
            Vec::new()
        } else {
            vec![unquote_pattern(pattern)]
        }
    } else {
        results
    }
}

#[allow(clippy::too_many_arguments)]
fn glob_walk(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    current_vfs: &VfsPath,
    display_prefix: &str,
    segments: &[Vec<PatChar>],
    seg_idx: usize,
    trailing_slash: bool,
    opts: &ShellOptions,
    out: &mut Vec<String>,
) {
    if seg_idx >= segments.len() {
        let mut rendered = display_prefix.to_owned();
        if trailing_slash && !rendered.ends_with('/') {
            rendered.push('/');
        }
        out.push(rendered);
        return;
    }

    let seg = &segments[seg_idx];
    let is_last = seg_idx + 1 == segments.len();
    let need_dir = !is_last || trailing_slash;

    if !has_glob_meta(seg, opts.extglob) {
        let literal = unquote_pattern(seg);
        let next_display = join_display(display_prefix, &literal);
        if literal == "." || literal == ".." {
            let next_vfs = match resolve_vfs_path(current_vfs, &literal) {
                Ok(p) => p,
                Err(_) => return,
            };
            if vfs
                .stat_with_ctx(proc_info, &next_vfs, true)
                .is_ok_and(|m| m.file_type == FileType::Dir)
            {
                glob_walk(
                    vfs,
                    proc_info,
                    &next_vfs,
                    &next_display,
                    segments,
                    seg_idx + 1,
                    trailing_slash,
                    opts,
                    out,
                );
            }
            return;
        }
        let Ok(next_vfs) = current_vfs.join(&literal) else {
            return;
        };
        let stat_res = vfs.stat_with_ctx(proc_info, &next_vfs, need_dir);
        if let Ok(meta) = stat_res
            && (!need_dir || meta.file_type == FileType::Dir)
        {
            glob_walk(
                vfs,
                proc_info,
                &next_vfs,
                &next_display,
                segments,
                seg_idx + 1,
                trailing_slash,
                opts,
                out,
            );
        }
        return;
    }

    let Ok(entries) = vfs.read_dir_with_ctx(proc_info, current_vfs) else {
        return;
    };

    let explicit_dot = seg.first().is_some_and(|p| p.ch == '.');

    for entry in entries {
        if entry.name.starts_with('.') && !explicit_dot && !opts.dotglob {
            continue;
        }
        if !match_pattern(seg, &entry.name, opts.extglob, opts.nocaseglob) {
            continue;
        }
        let Ok(next_vfs) = current_vfs.join(&entry.name) else {
            continue;
        };
        if need_dir {
            let Ok(meta) = vfs.stat_with_ctx(proc_info, &next_vfs, true) else {
                continue;
            };
            if meta.file_type != FileType::Dir {
                continue;
            }
        }
        let next_display = join_display(display_prefix, &entry.name);
        glob_walk(
            vfs,
            proc_info,
            &next_vfs,
            &next_display,
            segments,
            seg_idx + 1,
            trailing_slash,
            opts,
            out,
        );
    }
}

fn join_display(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else if prefix == "/" {
        format!("/{name}")
    } else if prefix.ends_with('/') {
        format!("{prefix}{name}")
    } else {
        format!("{prefix}/{name}")
    }
}

fn char_eq(a: char, b: char, nocase: bool) -> bool {
    if nocase {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

fn match_pat_slice(pat: &[PatChar], text: &[char], extglob: bool, nocase: bool) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }

    let first = pat[0];
    if !first.quoted {
        // Extglob check: ?(...), *(...), +(...), @(...), !(...)
        if extglob
            && matches!(first.ch, '?' | '*' | '+' | '@' | '!')
            && pat.len() > 1
            && !pat[1].quoted
            && pat[1].ch == '('
            && let Some(close_idx) = find_matching_paren(pat, 1)
        {
            let branches = split_extglob_branches(&pat[2..close_idx]);
            let rest = &pat[close_idx + 1..];
            return match_extglob(first.ch, &branches, rest, text, extglob, nocase);
        }

        match first.ch {
            '*' => {
                // Collapse consecutive unquoted '*' to prevent exponential backtracking.
                let mut next_pat = 1;
                while next_pat < pat.len() && !pat[next_pat].quoted && pat[next_pat].ch == '*' {
                    next_pat += 1;
                }
                let rest = &pat[next_pat..];
                for split in 0..=text.len() {
                    if match_pat_slice(rest, &text[split..], extglob, nocase) {
                        return true;
                    }
                }
                return false;
            }
            '?' => {
                if text.is_empty() {
                    return false;
                }
                return match_pat_slice(&pat[1..], &text[1..], extglob, nocase);
            }
            '[' => {
                if let Some(close_idx) = find_bracket_end(pat, 0) {
                    if text.is_empty() {
                        return false;
                    }
                    if match_bracket(&pat[1..close_idx], text[0], nocase) {
                        return match_pat_slice(&pat[close_idx + 1..], &text[1..], extglob, nocase);
                    }
                    return false;
                }
            }
            _ => {}
        }
    }

    if text.is_empty() {
        return false;
    }
    if char_eq(first.ch, text[0], nocase) {
        match_pat_slice(&pat[1..], &text[1..], extglob, nocase)
    } else {
        false
    }
}

fn match_extglob(
    kind: char,
    branches: &[&[PatChar]],
    rest: &[PatChar],
    text: &[char],
    extglob: bool,
    nocase: bool,
) -> bool {
    match kind {
        '@' => {
            for split in 0..=text.len() {
                let prefix = &text[..split];
                if branches
                    .iter()
                    .any(|b| match_pat_slice(b, prefix, extglob, nocase))
                    && match_pat_slice(rest, &text[split..], extglob, nocase)
                {
                    return true;
                }
            }
            false
        }
        '?' => {
            if match_pat_slice(rest, text, extglob, nocase) {
                return true;
            }
            for split in 0..=text.len() {
                let prefix = &text[..split];
                if branches
                    .iter()
                    .any(|b| match_pat_slice(b, prefix, extglob, nocase))
                    && match_pat_slice(rest, &text[split..], extglob, nocase)
                {
                    return true;
                }
            }
            false
        }
        '*' => {
            if match_pat_slice(rest, text, extglob, nocase) {
                return true;
            }
            for split in 1..=text.len() {
                let prefix = &text[..split];
                if branches
                    .iter()
                    .any(|b| match_pat_slice(b, prefix, extglob, nocase))
                    && match_extglob('*', branches, rest, &text[split..], extglob, nocase)
                {
                    return true;
                }
            }
            false
        }
        '+' => {
            for split in 0..=text.len() {
                let prefix = &text[..split];
                if branches
                    .iter()
                    .any(|b| match_pat_slice(b, prefix, extglob, nocase))
                {
                    if match_pat_slice(rest, &text[split..], extglob, nocase) {
                        return true;
                    }
                    if split > 0
                        && match_extglob('+', branches, rest, &text[split..], extglob, nocase)
                    {
                        return true;
                    }
                }
            }
            false
        }
        '!' => {
            for split in 0..=text.len() {
                let prefix = &text[..split];
                let matched_any = branches
                    .iter()
                    .any(|b| match_pat_slice(b, prefix, extglob, nocase));
                if !matched_any && match_pat_slice(rest, &text[split..], extglob, nocase) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn find_matching_paren(pat: &[PatChar], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < pat.len() {
        let pc = pat[i];
        if !pc.quoted {
            if pc.ch == '(' {
                depth += 1;
            } else if pc.ch == ')' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            } else if pc.ch == '['
                && let Some(end) = find_bracket_end(pat, i)
            {
                i = end;
            }
        }
        i += 1;
    }
    None
}

fn split_extglob_branches(inner: &[PatChar]) -> Vec<&[PatChar]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    let mut i = 0;
    while i < inner.len() {
        let pc = inner[i];
        if !pc.quoted {
            if pc.ch == '(' {
                depth += 1;
            } else if pc.ch == ')' {
                depth = depth.saturating_sub(1);
            } else if pc.ch == '['
                && let Some(end) = find_bracket_end(inner, i)
            {
                i = end;
            } else if pc.ch == '|' && depth == 0 {
                out.push(&inner[start..i]);
                start = i + 1;
            }
        }
        i += 1;
    }
    out.push(&inner[start..]);
    out
}

fn find_bracket_end(pat: &[PatChar], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    if i < pat.len() && !pat[i].quoted && (pat[i].ch == '!' || pat[i].ch == '^') {
        i += 1;
    }
    if i < pat.len() && !pat[i].quoted && pat[i].ch == ']' {
        i += 1;
    }
    while i < pat.len() {
        if !pat[i].quoted && pat[i].ch == '[' && i + 1 < pat.len() && pat[i + 1].ch == ':' {
            // Skip [:class:]
            let mut j = i + 2;
            while j + 1 < pat.len() {
                if pat[j].ch == ':' && pat[j + 1].ch == ']' {
                    i = j + 2;
                    break;
                }
                j += 1;
            }
            if j + 1 < pat.len() {
                continue;
            }
        }
        if !pat[i].quoted && pat[i].ch == ']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn match_bracket(inner: &[PatChar], c: char, nocase: bool) -> bool {
    if inner.is_empty() {
        return false;
    }
    let mut idx = 0;
    let invert = if !inner[0].quoted && (inner[0].ch == '!' || inner[0].ch == '^') {
        idx = 1;
        true
    } else {
        false
    };
    let mut matched = false;
    while idx < inner.len() {
        // POSIX character class [:alpha:]
        if !inner[idx].quoted
            && inner[idx].ch == '['
            && idx + 1 < inner.len()
            && inner[idx + 1].ch == ':'
            && let Some(end_offset) = inner[idx + 2..]
                .windows(2)
                .position(|w| w[0].ch == ':' && w[1].ch == ']')
        {
            let class_name: String = inner[idx + 2..idx + 2 + end_offset]
                .iter()
                .map(|p| p.ch)
                .collect();
            if match_posix_class(&class_name, c) {
                matched = true;
            }
            idx += 2 + end_offset + 2;
            continue;
        }

        let start_ch = inner[idx].ch;
        if idx + 2 < inner.len() && !inner[idx + 1].quoted && inner[idx + 1].ch == '-' {
            let end_ch = inner[idx + 2].ch;
            if in_char_range(c, start_ch, end_ch, nocase) {
                matched = true;
            }
            idx += 3;
        } else {
            if char_eq(start_ch, c, nocase) {
                matched = true;
            }
            idx += 1;
        }
    }
    if invert { !matched } else { matched }
}

fn in_char_range(c: char, start: char, end: char, nocase: bool) -> bool {
    if start > end {
        return false;
    }
    if nocase {
        let cl = c.to_ascii_lowercase();
        let sl = start.to_ascii_lowercase();
        let el = end.to_ascii_lowercase();
        cl >= sl && cl <= el
    } else {
        c >= start && c <= end
    }
}

fn match_posix_class(name: &str, c: char) -> bool {
    match name {
        "alnum" => c.is_ascii_alphanumeric(),
        "alpha" => c.is_ascii_alphabetic(),
        "ascii" => c.is_ascii(),
        "blank" => c == ' ' || c == '\t',
        "cntrl" => c.is_ascii_control(),
        "digit" => c.is_ascii_digit(),
        "graph" => c.is_ascii_graphic(),
        "lower" => c.is_ascii_lowercase(),
        "print" => c.is_ascii_graphic() || c == ' ',
        "punct" => c.is_ascii_punctuation(),
        "space" => c.is_ascii_whitespace(),
        "upper" => c.is_ascii_uppercase(),
        "word" => c.is_ascii_alphanumeric() || c == '_',
        "xdigit" => c.is_ascii_hexdigit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_pattern_matching_works() {
        assert!(match_pattern_str("*.rs", "main.rs", true, false));
        assert!(!match_pattern_str("*.rs", "main.py", true, false));
        assert!(match_pattern_str("a?c", "abc", true, false));
        assert!(match_pattern_str("[a-c][0-9]", "b5", true, false));
        assert!(match_pattern_str("[!0-9]*", "abc", true, false));
        assert!(!match_pattern_str("[!0-9]*", "1abc", true, false));
        assert!(match_pattern_str("+(ab|cd)", "abcdab", true, false));
        assert!(match_pattern_str("!(*.o)", "foo.c", true, false));
        assert!(!match_pattern_str("!(*.o)", "foo.o", true, false));
    }

    #[test]
    fn prefix_suffix_and_replace_patterns() {
        let pat = parse_pattern_str("*/");
        assert_eq!(strip_prefix("a/b/c", &pat, false, true), "b/c");
        assert_eq!(strip_prefix("a/b/c", &pat, true, true), "c");

        let suf = parse_pattern_str(".*");
        assert_eq!(strip_suffix("foo.tar.gz", &suf, false, true), "foo.tar");
        assert_eq!(strip_suffix("foo.tar.gz", &suf, true, true), "foo");

        let rpat = parse_pattern_str("foo");
        assert_eq!(
            replace_pattern("foo bar foo", &rpat, "baz", ReplaceMode::First, true),
            "baz bar foo"
        );
        assert_eq!(
            replace_pattern("foo bar foo", &rpat, "baz", ReplaceMode::All, true),
            "baz bar baz"
        );
    }
}
