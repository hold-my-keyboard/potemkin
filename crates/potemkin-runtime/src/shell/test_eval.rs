use std::collections::BTreeMap;

use brush_parser::ast::{BinaryPredicate, TestExpr, UnaryPredicate};
use potemkin_vfs::{FileType, Metadata, ProcessContextInfo, VirtualRoot};

use crate::shell::glob::{PatChar, match_pattern};
use crate::shell::state::{ShellState, VarValue, resolve_vfs_path};

/// Evaluate a POSIX `[ ... ]` / `test` expression.
pub fn eval_test_expr(state: &ShellState, expr: &TestExpr) -> Result<bool, String> {
    match expr {
        TestExpr::False => Ok(false),
        TestExpr::Literal(s) => Ok(!s.is_empty()),
        TestExpr::And(l, r) => Ok(eval_test_expr(state, l)? && eval_test_expr(state, r)?),
        TestExpr::Or(l, r) => Ok(eval_test_expr(state, l)? || eval_test_expr(state, r)?),
        TestExpr::Not(inner) => Ok(!eval_test_expr(state, inner)?),
        TestExpr::Parenthesized(inner) => eval_test_expr(state, inner),
        TestExpr::UnaryTest(pred, arg) => eval_unary_predicate(state, pred, arg),
        TestExpr::BinaryTest(pred, left, right) => {
            eval_binary_predicate_strs(state, pred, left, right, None)
        }
    }
}

/// Evaluate a unary predicate (`-f`, `-d`, `-e`, `-z`, `-n`, `-v`, `-o`, etc.) against VFS/state.
pub fn eval_unary_predicate(
    state: &ShellState,
    pred: &UnaryPredicate,
    arg: &str,
) -> Result<bool, String> {
    match pred {
        UnaryPredicate::StringHasZeroLength => Ok(arg.is_empty()),
        UnaryPredicate::StringHasNonZeroLength => Ok(!arg.is_empty()),
        UnaryPredicate::ShellOptionEnabled => Ok(state.options.get_named(arg).unwrap_or(false)),
        UnaryPredicate::ShellVariableIsSetAndAssigned => {
            if let Some((base, idx)) = parse_array_ref(arg) {
                let Some(var) = state.peek_var(base) else {
                    return Ok(false);
                };
                Ok(match var.value {
                    VarValue::IndexedArray(map) => idx
                        .parse::<usize>()
                        .ok()
                        .is_some_and(|i| map.contains_key(&i)),
                    VarValue::AssocArray(map) => map.contains_key(idx),
                    VarValue::Scalar(_) => idx == "0",
                })
            } else {
                Ok(state.peek_var(arg).is_some())
            }
        }
        UnaryPredicate::ShellVariableIsSetAndNameRef => {
            Ok(state.vars.get(arg).is_some_and(|v| v.nameref))
        }
        UnaryPredicate::FdIsOpenTerminal => {
            let _ = arg.parse::<u32>();
            // Virtual sandbox has no interactive host TTY device attached.
            Ok(false)
        }
        _ => Ok(eval_vfs_unary_predicate(
            &state.vfs,
            &state.proc_info(),
            pred,
            arg,
        )),
    }
}

fn parse_array_ref(s: &str) -> Option<(&str, &str)> {
    let open = s.find('[')?;
    if !s.ends_with(']') {
        return None;
    }
    Some((&s[..open], &s[open + 1..s.len() - 1]))
}

fn eval_vfs_unary_predicate(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    pred: &UnaryPredicate,
    raw_path: &str,
) -> bool {
    let Ok(path) = resolve_vfs_path(&proc_info.cwd, raw_path) else {
        return false;
    };

    if matches!(pred, UnaryPredicate::FileExistsAndIsSymlink) {
        return vfs
            .stat_with_ctx(proc_info, &path, false)
            .is_ok_and(|m| m.file_type == FileType::Symlink);
    }

    let Ok(meta) = vfs.stat_with_ctx(proc_info, &path, true) else {
        return false;
    };

    match pred {
        UnaryPredicate::FileExists => true,
        UnaryPredicate::FileExistsAndIsDir => meta.file_type == FileType::Dir,
        UnaryPredicate::FileExistsAndIsRegularFile => meta.file_type == FileType::File,
        UnaryPredicate::FileExistsAndIsBlockSpecialFile => meta.file_type == FileType::BlockDevice,
        UnaryPredicate::FileExistsAndIsCharSpecialFile => meta.file_type == FileType::CharDevice,
        UnaryPredicate::FileExistsAndIsFifo => meta.file_type == FileType::Fifo,
        UnaryPredicate::FileExistsAndIsSocket => false,
        UnaryPredicate::FileExistsAndIsNotZeroLength => meta.len > 0,
        UnaryPredicate::FileExistsAndIsSetuid => (meta.mode & 0o4000) != 0,
        UnaryPredicate::FileExistsAndIsSetgid => (meta.mode & 0o2000) != 0,
        UnaryPredicate::FileExistsAndHasStickyBit => (meta.mode & 0o1000) != 0,
        UnaryPredicate::FileExistsAndOwnedByEffectiveUserId => meta.uid == proc_info.uid,
        UnaryPredicate::FileExistsAndOwnedByEffectiveGroupId => meta.gid == proc_info.gid,
        UnaryPredicate::FileExistsAndModifiedSinceLastRead => meta.mtime_ns > meta.atime_ns,
        UnaryPredicate::FileExistsAndIsReadable => check_dac(proc_info, &meta, 0o4),
        UnaryPredicate::FileExistsAndIsWritable => {
            let mount_ro = vfs
                .resolve_mount(&path)
                .is_ok_and(|(m, _)| m.is_readonly() && meta.file_type != FileType::CharDevice);
            !mount_ro && check_dac(proc_info, &meta, 0o2)
        }
        UnaryPredicate::FileExistsAndIsExecutable => check_dac(proc_info, &meta, 0o1),
        _ => false,
    }
}

/// Evaluate a binary predicate (`=`, `==`, `!=`, `=~`, `-eq`, `-nt`, `-ef`, etc.).
pub fn eval_binary_predicate_strs(
    state: &ShellState,
    pred: &BinaryPredicate,
    left: &str,
    right: &str,
    right_pattern: Option<&[PatChar]>,
) -> Result<bool, String> {
    let proc_info = state.proc_info();
    match pred {
        BinaryPredicate::StringExactlyMatchesString => Ok(left == right),
        BinaryPredicate::StringDoesNotExactlyMatchString => Ok(left != right),
        BinaryPredicate::StringExactlyMatchesPattern => {
            if let Some(pat) = right_pattern {
                Ok(match_pattern(pat, left, state.options.extglob, false))
            } else {
                Ok(left == right)
            }
        }
        BinaryPredicate::StringDoesNotExactlyMatchPattern => {
            if let Some(pat) = right_pattern {
                Ok(!match_pattern(pat, left, state.options.extglob, false))
            } else {
                Ok(left != right)
            }
        }
        BinaryPredicate::StringMatchesRegex | BinaryPredicate::StringContainsSubstring => {
            Ok(regex_find(right, left).is_some())
        }
        BinaryPredicate::LeftSortsBeforeRight => Ok(left < right),
        BinaryPredicate::LeftSortsAfterRight => Ok(left > right),
        BinaryPredicate::ArithmeticEqualTo
        | BinaryPredicate::ArithmeticNotEqualTo
        | BinaryPredicate::ArithmeticLessThan
        | BinaryPredicate::ArithmeticLessThanOrEqualTo
        | BinaryPredicate::ArithmeticGreaterThan
        | BinaryPredicate::ArithmeticGreaterThanOrEqualTo => {
            let l = left
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("{left}: integer expression expected"))?;
            let r = right
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("{right}: integer expression expected"))?;
            Ok(match pred {
                BinaryPredicate::ArithmeticEqualTo => l == r,
                BinaryPredicate::ArithmeticNotEqualTo => l != r,
                BinaryPredicate::ArithmeticLessThan => l < r,
                BinaryPredicate::ArithmeticLessThanOrEqualTo => l <= r,
                BinaryPredicate::ArithmeticGreaterThan => l > r,
                BinaryPredicate::ArithmeticGreaterThanOrEqualTo => l >= r,
                _ => false,
            })
        }
        BinaryPredicate::FilesReferToSameDeviceAndInodeNumbers => {
            let Ok(lp) = resolve_vfs_path(&proc_info.cwd, left) else {
                return Ok(false);
            };
            let Ok(rp) = resolve_vfs_path(&proc_info.cwd, right) else {
                return Ok(false);
            };
            let Ok(lm) = state.vfs.stat_with_ctx(&proc_info, &lp, true) else {
                return Ok(false);
            };
            let Ok(rm) = state.vfs.stat_with_ctx(&proc_info, &rp, true) else {
                return Ok(false);
            };
            Ok(lm.ino == rm.ino && lm.ino != 0)
        }
        BinaryPredicate::LeftFileIsNewerOrExistsWhenRightDoesNot => {
            let l_meta = resolve_vfs_path(&proc_info.cwd, left)
                .ok()
                .and_then(|p| state.vfs.stat_with_ctx(&proc_info, &p, true).ok());
            let r_meta = resolve_vfs_path(&proc_info.cwd, right)
                .ok()
                .and_then(|p| state.vfs.stat_with_ctx(&proc_info, &p, true).ok());
            Ok(match (l_meta, r_meta) {
                (Some(l), Some(r)) => l.mtime_ns > r.mtime_ns,
                (Some(_), None) => true,
                (None, _) => false,
            })
        }
        BinaryPredicate::LeftFileIsOlderOrDoesNotExistWhenRightDoes => {
            let l_meta = resolve_vfs_path(&proc_info.cwd, left)
                .ok()
                .and_then(|p| state.vfs.stat_with_ctx(&proc_info, &p, true).ok());
            let r_meta = resolve_vfs_path(&proc_info.cwd, right)
                .ok()
                .and_then(|p| state.vfs.stat_with_ctx(&proc_info, &p, true).ok());
            Ok(match (l_meta, r_meta) {
                (Some(l), Some(r)) => l.mtime_ns < r.mtime_ns,
                (None, Some(_)) => true,
                (_, None) => false,
            })
        }
    }
}

/// Evaluate `=~` regex matching and return capture groups (`BASH_REMATCH`) if matched.
pub fn eval_regex_match_captures(pattern: &str, text: &str) -> Option<Vec<String>> {
    regex_find(pattern, text)
}

/// POSIX DAC permission check (consistent with `potemkin-vfs`).
pub fn check_dac(proc_info: &ProcessContextInfo, meta: &Metadata, needed: u32) -> bool {
    if proc_info.uid == 0 {
        if needed == 0o1 && meta.file_type != FileType::Dir {
            return (meta.mode & 0o111) != 0;
        }
        return true;
    }
    let shift = if proc_info.uid == meta.uid {
        6
    } else if proc_info.gid == meta.gid {
        3
    } else {
        0
    };
    let bits = (meta.mode >> shift) & 0o7;
    (bits & needed) == needed
}

// --- Lightweight pure-Rust ERE matcher for `[[ ... =~ ... ]]` ---

#[derive(Clone, Debug)]
enum ReNode {
    Seq(Vec<ReNode>),
    Alt(Vec<ReNode>),
    Group(usize, Box<ReNode>),
    Repeat {
        node: Box<ReNode>,
        min: usize,
        max: Option<usize>,
    },
    AnchorStart,
    AnchorEnd,
    AnyChar,
    Literal(char),
    Class {
        invert: bool,
        ranges: Vec<ClassItem>,
    },
}

#[derive(Clone, Debug)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Posix(String),
}

fn regex_find(pattern: &str, text: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = ReParser {
        chars: &chars,
        pos: 0,
        next_group: 1,
    };
    let ast = parser.parse_alt();
    let text_chars: Vec<char> = text.chars().collect();

    for start in 0..=text_chars.len() {
        let mut caps: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        if let Some(end) = match_node(&ast, &text_chars, start, &mut caps) {
            let max_grp = caps.keys().max().copied().unwrap_or(0);
            let mut out = Vec::with_capacity(max_grp + 1);
            out.push(text_chars[start..end].iter().collect());
            for g in 1..=max_grp {
                if let Some(&(gs, ge)) = caps.get(&g) {
                    out.push(text_chars[gs..ge].iter().collect());
                } else {
                    out.push(String::new());
                }
            }
            return Some(out);
        }
    }
    None
}

struct ReParser<'a> {
    chars: &'a [char],
    pos: usize,
    next_group: usize,
}

impl<'a> ReParser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self) -> ReNode {
        let mut branches = vec![self.parse_seq()];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq());
        }
        if branches.len() == 1 {
            branches
                .into_iter()
                .next()
                .unwrap_or(ReNode::Seq(Vec::new()))
        } else {
            ReNode::Alt(branches)
        }
    }

    fn parse_seq(&mut self) -> ReNode {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            items.push(self.parse_quantified());
        }
        ReNode::Seq(items)
    }

    fn parse_quantified(&mut self) -> ReNode {
        let atom = self.parse_atom();
        match self.peek() {
            Some('*') => {
                self.pos += 1;
                ReNode::Repeat {
                    node: Box::new(atom),
                    min: 0,
                    max: None,
                }
            }
            Some('+') => {
                self.pos += 1;
                ReNode::Repeat {
                    node: Box::new(atom),
                    min: 1,
                    max: None,
                }
            }
            Some('?') => {
                self.pos += 1;
                ReNode::Repeat {
                    node: Box::new(atom),
                    min: 0,
                    max: Some(1),
                }
            }
            Some('{') => {
                let save = self.pos;
                if let Some((min, max)) = self.try_parse_brace_quantifier() {
                    ReNode::Repeat {
                        node: Box::new(atom),
                        min,
                        max,
                    }
                } else {
                    self.pos = save;
                    atom
                }
            }
            _ => atom,
        }
    }

    fn try_parse_brace_quantifier(&mut self) -> Option<(usize, Option<usize>)> {
        self.pos += 1; // '{'
        let min_start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        let min_str: String = self.chars[min_start..self.pos].iter().collect();
        let min: usize = min_str.parse().ok()?;
        match self.peek() {
            Some('}') => {
                self.pos += 1;
                Some((min, Some(min)))
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some((min, None));
                }
                let max_start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.peek() != Some('}') {
                    return None;
                }
                let max_str: String = self.chars[max_start..self.pos].iter().collect();
                let max: usize = max_str.parse().ok()?;
                self.pos += 1;
                Some((min, Some(max)))
            }
            _ => None,
        }
    }

    fn parse_atom(&mut self) -> ReNode {
        match self.next() {
            Some('^') => ReNode::AnchorStart,
            Some('$') => ReNode::AnchorEnd,
            Some('.') => ReNode::AnyChar,
            Some('(') => {
                let grp = self.next_group;
                self.next_group += 1;
                let inner = self.parse_alt();
                if self.peek() == Some(')') {
                    self.pos += 1;
                }
                ReNode::Group(grp, Box::new(inner))
            }
            Some('[') => self.parse_class(),
            Some('\\') => match self.next() {
                Some('d') => ReNode::Class {
                    invert: false,
                    ranges: vec![ClassItem::Posix("digit".to_owned())],
                },
                Some('w') => ReNode::Class {
                    invert: false,
                    ranges: vec![ClassItem::Posix("word".to_owned())],
                },
                Some('s') => ReNode::Class {
                    invert: false,
                    ranges: vec![ClassItem::Posix("space".to_owned())],
                },
                Some(c) => ReNode::Literal(c),
                None => ReNode::Literal('\\'),
            },
            Some(c) => ReNode::Literal(c),
            None => ReNode::Seq(Vec::new()),
        }
    }

    fn parse_class(&mut self) -> ReNode {
        let mut invert = false;
        if self.peek() == Some('^') {
            invert = true;
            self.pos += 1;
        }
        let mut ranges = Vec::new();
        let mut first = true;
        while let Some(c) = self.peek() {
            if c == ']' && !first {
                self.pos += 1;
                return ReNode::Class { invert, ranges };
            }
            first = false;
            if c == '[' && self.chars.get(self.pos + 1) == Some(&':') {
                let start = self.pos + 2;
                let mut end = start;
                while end + 1 < self.chars.len()
                    && !(self.chars[end] == ':' && self.chars[end + 1] == ']')
                {
                    end += 1;
                }
                if end + 1 < self.chars.len() {
                    let name: String = self.chars[start..end].iter().collect();
                    ranges.push(ClassItem::Posix(name));
                    self.pos = end + 2;
                    continue;
                }
            }
            let ch = self.next().unwrap_or(c);
            let actual = if ch == '\\' {
                self.next().unwrap_or('\\')
            } else {
                ch
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&nc| nc != ']')
            {
                self.pos += 1;
                let end_ch = self.next().unwrap_or(actual);
                ranges.push(ClassItem::Range(actual, end_ch));
            } else {
                ranges.push(ClassItem::Single(actual));
            }
        }
        ReNode::Class { invert, ranges }
    }
}

fn match_node(
    node: &ReNode,
    text: &[char],
    pos: usize,
    caps: &mut BTreeMap<usize, (usize, usize)>,
) -> Option<usize> {
    match node {
        ReNode::Seq(nodes) => match_seq(nodes, text, pos, caps),
        ReNode::Alt(branches) => {
            for b in branches {
                let mut saved = caps.clone();
                if let Some(end) = match_node(b, text, pos, &mut saved) {
                    *caps = saved;
                    return Some(end);
                }
            }
            None
        }
        ReNode::Group(grp, inner) => {
            let mut saved = caps.clone();
            let end = match_node(inner, text, pos, &mut saved)?;
            saved.insert(*grp, (pos, end));
            *caps = saved;
            Some(end)
        }
        ReNode::Repeat { node, min, max } => {
            // Greedy match with backtracking via sequence continuation handled by collecting
            // positions; simple greedy fallback for standalone node:
            let mut positions = vec![(pos, caps.clone())];
            let mut cur_pos = pos;
            let mut cur_caps = caps.clone();
            let limit = max.unwrap_or(text.len().saturating_sub(pos) + 1);
            for _ in 0..limit {
                let mut next_caps = cur_caps.clone();
                if let Some(next_pos) = match_node(node, text, cur_pos, &mut next_caps) {
                    if next_pos == cur_pos && positions.len() > *min {
                        break;
                    }
                    cur_pos = next_pos;
                    cur_caps = next_caps;
                    positions.push((cur_pos, cur_caps.clone()));
                } else {
                    break;
                }
            }
            if positions.len() <= *min {
                return None;
            }
            let (end, final_caps) = positions.pop()?;
            *caps = final_caps;
            Some(end)
        }
        ReNode::AnchorStart => (pos == 0).then_some(pos),
        ReNode::AnchorEnd => (pos == text.len()).then_some(pos),
        ReNode::AnyChar => (pos < text.len()).then_some(pos + 1),
        ReNode::Literal(c) => (text.get(pos) == Some(c)).then_some(pos + 1),
        ReNode::Class { invert, ranges } => {
            let c = *text.get(pos)?;
            let matched = ranges.iter().any(|item| match item {
                ClassItem::Single(sc) => *sc == c,
                ClassItem::Range(a, b) => c >= *a && c <= *b,
                ClassItem::Posix(name) => match name.as_str() {
                    "alnum" => c.is_ascii_alphanumeric(),
                    "alpha" => c.is_ascii_alphabetic(),
                    "digit" => c.is_ascii_digit(),
                    "lower" => c.is_ascii_lowercase(),
                    "upper" => c.is_ascii_uppercase(),
                    "space" => c.is_ascii_whitespace(),
                    "word" => c.is_ascii_alphanumeric() || c == '_',
                    "xdigit" => c.is_ascii_hexdigit(),
                    _ => false,
                },
            });
            if (*invert && !matched) || (!*invert && matched) {
                Some(pos + 1)
            } else {
                None
            }
        }
    }
}

fn match_seq(
    nodes: &[ReNode],
    text: &[char],
    pos: usize,
    caps: &mut BTreeMap<usize, (usize, usize)>,
) -> Option<usize> {
    if nodes.is_empty() {
        return Some(pos);
    }
    if let ReNode::Repeat { node, min, max } = &nodes[0] {
        let mut states = vec![(pos, caps.clone())];
        let mut cur_pos = pos;
        let mut cur_caps = caps.clone();
        let limit = max.unwrap_or(text.len().saturating_sub(pos) + 1);
        for _ in 0..limit {
            let mut next_caps = cur_caps.clone();
            if let Some(next_pos) = match_node(node, text, cur_pos, &mut next_caps) {
                if next_pos == cur_pos && states.len() > *min {
                    break;
                }
                cur_pos = next_pos;
                cur_caps = next_caps;
                states.push((cur_pos, cur_caps.clone()));
            } else {
                break;
            }
        }
        for idx in (*min..states.len()).rev() {
            let (try_pos, mut try_caps) = states[idx].clone();
            if let Some(end) = match_seq(&nodes[1..], text, try_pos, &mut try_caps) {
                *caps = try_caps;
                return Some(end);
            }
        }
        None
    } else {
        let mut saved = caps.clone();
        let next_pos = match_node(&nodes[0], text, pos, &mut saved)?;
        let end = match_seq(&nodes[1..], text, next_pos, &mut saved)?;
        *caps = saved;
        Some(end)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn regex_matching_and_captures() {
        let caps = eval_regex_match_captures("^([a-z]+)-([0-9]+)$", "foo-42").expect("match");
        assert_eq!(caps, vec!["foo-42", "foo", "42"]);
        assert!(eval_regex_match_captures("^abc$", "abcd").is_none());
    }
}
