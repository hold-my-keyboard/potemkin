use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::ExitCode;

use regex::Regex;

// ============================================================================
// Lexer
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Number(f64),
    Str(String),
    Regex(String),
    Dollar,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Newline,
    Colon,
    Question,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    PlusPlus,
    MinusMinus,
    Assign,
    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    PercentAssign,
    CaretAssign,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Append,
    Tilde,
    NotTilde,
    And,
    Or,
    Bang,
    In,
    Begin,
    End,
    If,
    Else,
    While,
    Do,
    For,
    Break,
    Continue,
    Next,
    Exit,
    Return,
    Function,
    Delete,
    Print,
    Printf,
    Eof,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut toks = Vec::new();

    let can_be_regex = |prev: Option<&Tok>| -> bool {
        !matches!(
            prev,
            Some(
                Tok::Ident(_)
                    | Tok::Number(_)
                    | Tok::Str(_)
                    | Tok::RParen
                    | Tok::RBracket
                    | Tok::PlusPlus
                    | Tok::MinusMinus
            )
        )
    };

    while i < chars.len() {
        let c = chars[i];
        if c == ' ' || c == '\t' || c == '\r' {
            i += 1;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() && chars[i + 1] == '\n' {
            i += 2;
            continue;
        }
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '\n' {
            toks.push(Tok::Newline);
            i += 1;
            continue;
        }
        if c == '"' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    match chars[i] {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                } else {
                    s.push(chars[i]);
                }
                i += 1;
            }
            if i >= chars.len() {
                return Err("unterminated string literal".to_owned());
            }
            i += 1;
            toks.push(Tok::Str(s));
            continue;
        }
        if c == '/' && can_be_regex(toks.last()) {
            i += 1;
            let mut pat = String::new();
            let mut in_class = false;
            while i < chars.len() && (chars[i] != '/' || in_class) {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    if chars[i + 1] == '/' {
                        pat.push('/');
                    } else {
                        pat.push('\\');
                        pat.push(chars[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                if chars[i] == '[' {
                    in_class = true;
                } else if chars[i] == ']' {
                    in_class = false;
                }
                pat.push(chars[i]);
                i += 1;
            }
            if i >= chars.len() {
                return Err("unterminated regex literal".to_owned());
            }
            i += 1;
            toks.push(Tok::Regex(pat));
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let start = i;
            let mut saw_dot = c == '.';
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                if ch.is_ascii_digit() {
                    i += 1;
                } else if ch == '.' && !saw_dot {
                    saw_dot = true;
                    i += 1;
                } else if ch == 'e' || ch == 'E' {
                    i += 1;
                    if i < chars.len() && (chars[i] == '+' || chars[i] == '-') {
                        i += 1;
                    }
                } else {
                    break;
                }
            }
            let num_str: String = chars[start..i].iter().collect();
            let val = num_str
                .parse::<f64>()
                .map_err(|e| format!("invalid number '{num_str}': {e}"))?;
            toks.push(Tok::Number(val));
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let tok = match word.as_str() {
                "BEGIN" => Tok::Begin,
                "END" => Tok::End,
                "if" => Tok::If,
                "else" => Tok::Else,
                "while" => Tok::While,
                "do" => Tok::Do,
                "for" => Tok::For,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "next" => Tok::Next,
                "exit" => Tok::Exit,
                "return" => Tok::Return,
                "function" => Tok::Function,
                "delete" => Tok::Delete,
                "print" => Tok::Print,
                "printf" => Tok::Printf,
                "in" => Tok::In,
                _ => Tok::Ident(word),
            };
            toks.push(tok);
            continue;
        }

        let two = if i + 1 < chars.len() {
            Some((c, chars[i + 1]))
        } else {
            None
        };
        if let Some((a, b)) = two {
            let matched = match (a, b) {
                ('+', '+') => Some(Tok::PlusPlus),
                ('-', '-') => Some(Tok::MinusMinus),
                ('+', '=') => Some(Tok::PlusAssign),
                ('-', '=') => Some(Tok::MinusAssign),
                ('*', '=') => Some(Tok::StarAssign),
                ('/', '=') => Some(Tok::SlashAssign),
                ('%', '=') => Some(Tok::PercentAssign),
                ('^', '=') => Some(Tok::CaretAssign),
                ('=', '=') => Some(Tok::Eq),
                ('!', '=') => Some(Tok::Ne),
                ('<', '=') => Some(Tok::Le),
                ('>', '=') => Some(Tok::Ge),
                ('>', '>') => Some(Tok::Append),
                ('!', '~') => Some(Tok::NotTilde),
                ('&', '&') => Some(Tok::And),
                ('|', '|') => Some(Tok::Or),
                _ => None,
            };
            if let Some(t) = matched {
                toks.push(t);
                i += 2;
                continue;
            }
        }

        let single = match c {
            '$' => Tok::Dollar,
            '{' => Tok::LBrace,
            '}' => Tok::RBrace,
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            '[' => Tok::LBracket,
            ']' => Tok::RBracket,
            ',' => Tok::Comma,
            ';' => Tok::Semi,
            ':' => Tok::Colon,
            '?' => Tok::Question,
            '+' => Tok::Plus,
            '-' => Tok::Minus,
            '*' => Tok::Star,
            '/' => Tok::Slash,
            '%' => Tok::Percent,
            '^' => Tok::Caret,
            '=' => Tok::Assign,
            '<' => Tok::Lt,
            '>' => Tok::Gt,
            '~' => Tok::Tilde,
            '!' => Tok::Bang,
            other => return Err(format!("unexpected character '{other}'")),
        };
        toks.push(single);
        i += 1;
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

// ============================================================================
// AST
// ============================================================================

#[derive(Clone, Debug)]
enum Expr {
    Num(f64),
    Str(String),
    Regex(String),
    Var(String),
    Field(Box<Expr>),
    Index(String, Vec<Expr>),
    Assign(Box<Expr>, AssignOp, Box<Expr>),
    PreInc(Box<Expr>, i32),
    PostInc(Box<Expr>, i32),
    Unary(UnaryOp, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    In(Vec<Expr>, String),
    Call(String, Vec<Expr>),
}

#[derive(Copy, Clone, Debug)]
enum AssignOp {
    Set,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
}

#[derive(Copy, Clone, Debug)]
enum UnaryOp {
    Neg,
    Pos,
    Not,
}

#[derive(Copy, Clone, Debug)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Match,
    NotMatch,
    And,
    Or,
}

#[derive(Clone, Debug)]
enum Redir {
    Trunc(Expr),
    Append(Expr),
}

#[derive(Clone, Debug)]
enum Stmt {
    Block(Vec<Stmt>),
    Expr(Expr),
    Print(Vec<Expr>, Option<Redir>),
    Printf(Vec<Expr>, Option<Redir>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    DoWhile(Box<Stmt>, Expr),
    For(Option<Expr>, Option<Expr>, Option<Expr>, Box<Stmt>),
    ForIn(String, String, Box<Stmt>),
    Delete(String, Vec<Expr>),
    Break,
    Continue,
    Next,
    Exit(Option<Expr>),
    Return(Option<Expr>),
    Empty,
}

#[derive(Clone, Debug)]
enum Pattern {
    Always,
    Expr(Expr),
    Range(Expr, Expr),
}

#[derive(Clone, Debug)]
struct Rule {
    pattern: Pattern,
    action: Vec<Stmt>,
}

#[derive(Clone, Debug)]
struct FuncDef {
    params: Vec<String>,
    body: Vec<Stmt>,
}

struct Program {
    begins: Vec<Vec<Stmt>>,
    ends: Vec<Vec<Stmt>>,
    rules: Vec<Rule>,
    funcs: HashMap<String, FuncDef>,
}

// ============================================================================
// Parser
// ============================================================================

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn skip_nl(&mut self) {
        while matches!(self.peek(), Tok::Newline) {
            self.pos += 1;
        }
    }

    fn skip_seps(&mut self) {
        while matches!(self.peek(), Tok::Newline | Tok::Semi) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), String> {
        if self.peek() == expected {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {:?}", self.peek()))
        }
    }

    fn parse_program(&mut self) -> Result<Program, String> {
        let mut begins = Vec::new();
        let mut ends = Vec::new();
        let mut rules = Vec::new();
        let mut funcs = HashMap::new();

        loop {
            self.skip_seps();
            match self.peek() {
                Tok::Eof => break,
                Tok::Begin => {
                    self.pos += 1;
                    self.skip_nl();
                    begins.push(self.parse_block_stmts()?);
                }
                Tok::End => {
                    self.pos += 1;
                    self.skip_nl();
                    ends.push(self.parse_block_stmts()?);
                }
                Tok::Function => {
                    self.pos += 1;
                    let Tok::Ident(name) = self.next() else {
                        return Err("expected function name".to_owned());
                    };
                    self.expect(&Tok::LParen)?;
                    let mut params = Vec::new();
                    if *self.peek() != Tok::RParen {
                        loop {
                            let Tok::Ident(p) = self.next() else {
                                return Err("expected parameter name".to_owned());
                            };
                            params.push(p);
                            if *self.peek() == Tok::Comma {
                                self.pos += 1;
                                self.skip_nl();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    self.skip_nl();
                    let body = self.parse_block_stmts()?;
                    funcs.insert(name, FuncDef { params, body });
                }
                Tok::LBrace => {
                    let action = self.parse_block_stmts()?;
                    rules.push(Rule {
                        pattern: Pattern::Always,
                        action,
                    });
                }
                _ => {
                    let first = self.parse_expr()?;
                    let pattern = if *self.peek() == Tok::Comma {
                        self.pos += 1;
                        self.skip_nl();
                        let second = self.parse_expr()?;
                        Pattern::Range(first, second)
                    } else {
                        Pattern::Expr(first)
                    };
                    while matches!(self.peek(), Tok::Newline) {
                        // Allow `{` on same line only, or if next is LBrace? In AWK newline terminates a pattern-only rule!
                        break;
                    }
                    let action = if *self.peek() == Tok::LBrace {
                        self.parse_block_stmts()?
                    } else {
                        vec![Stmt::Print(Vec::new(), None)]
                    };
                    rules.push(Rule { pattern, action });
                }
            }
        }

        Ok(Program {
            begins,
            ends,
            rules,
            funcs,
        })
    }

    fn parse_block_stmts(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect(&Tok::LBrace)?;
        let mut stmts = Vec::new();
        loop {
            self.skip_seps();
            if *self.peek() == Tok::RBrace {
                self.pos += 1;
                break;
            }
            if *self.peek() == Tok::Eof {
                return Err("unterminated '{'".to_owned());
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        self.skip_nl();
        match self.peek().clone() {
            Tok::Semi => {
                self.pos += 1;
                Ok(Stmt::Empty)
            }
            Tok::LBrace => Ok(Stmt::Block(self.parse_block_stmts()?)),
            Tok::If => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                self.skip_nl();
                let then_s = self.parse_stmt()?;
                self.skip_nl();
                let else_s = if *self.peek() == Tok::Else {
                    self.pos += 1;
                    self.skip_nl();
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(Stmt::If(cond, Box::new(then_s), else_s))
            }
            Tok::While => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                self.skip_nl();
                let body = self.parse_stmt()?;
                Ok(Stmt::While(cond, Box::new(body)))
            }
            Tok::Do => {
                self.pos += 1;
                self.skip_nl();
                let body = self.parse_stmt()?;
                self.skip_nl();
                self.expect(&Tok::While)?;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr()?;
                self.expect(&Tok::RParen)?;
                Ok(Stmt::DoWhile(Box::new(body), cond))
            }
            Tok::For => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                // Check `for (k in arr)`
                if let (Tok::Ident(k), Some(Tok::In), Some(Tok::Ident(arr))) = (
                    self.peek().clone(),
                    self.toks.get(self.pos + 1).cloned(),
                    self.toks.get(self.pos + 2).cloned(),
                ) && matches!(self.toks.get(self.pos + 3), Some(Tok::RParen))
                {
                    let _ = (k.clone(), arr.clone());
                    self.pos += 4;
                    self.skip_nl();
                    let body = self.parse_stmt()?;
                    return Ok(Stmt::ForIn(k, arr, Box::new(body)));
                }
                let init = if *self.peek() == Tok::Semi {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::Semi)?;
                let cond = if *self.peek() == Tok::Semi {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::Semi)?;
                let step = if *self.peek() == Tok::RParen {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::RParen)?;
                self.skip_nl();
                let body = self.parse_stmt()?;
                Ok(Stmt::For(init, cond, step, Box::new(body)))
            }
            Tok::Break => {
                self.pos += 1;
                Ok(Stmt::Break)
            }
            Tok::Continue => {
                self.pos += 1;
                Ok(Stmt::Continue)
            }
            Tok::Next => {
                self.pos += 1;
                Ok(Stmt::Next)
            }
            Tok::Exit => {
                self.pos += 1;
                let e = if matches!(
                    self.peek(),
                    Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof
                ) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                Ok(Stmt::Exit(e))
            }
            Tok::Return => {
                self.pos += 1;
                let e = if matches!(
                    self.peek(),
                    Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof
                ) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                Ok(Stmt::Return(e))
            }
            Tok::Delete => {
                self.pos += 1;
                let Tok::Ident(arr) = self.next() else {
                    return Err("expected array name after delete".to_owned());
                };
                if *self.peek() == Tok::LBracket {
                    self.pos += 1;
                    let idx = self.parse_expr_list(Tok::RBracket)?;
                    self.expect(&Tok::RBracket)?;
                    Ok(Stmt::Delete(arr, idx))
                } else {
                    Ok(Stmt::Delete(arr, Vec::new()))
                }
            }
            Tok::Print => {
                self.pos += 1;
                let (exprs, redir) = self.parse_print_args(false)?;
                Ok(Stmt::Print(exprs, redir))
            }
            Tok::Printf => {
                self.pos += 1;
                let (exprs, redir) = self.parse_print_args(true)?;
                Ok(Stmt::Printf(exprs, redir))
            }
            _ => Ok(Stmt::Expr(self.parse_expr()?)),
        }
    }

    fn parse_print_args(&mut self, require_one: bool) -> Result<(Vec<Expr>, Option<Redir>), String> {
        let mut exprs = Vec::new();
        if !matches!(
            self.peek(),
            Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof | Tok::Gt | Tok::Append
        ) {
            // Handle optional outer parens `print(a, b)` when not followed by binary op? Wait: `parse_print_expr` stops at `>`/`>>`!
            loop {
                exprs.push(self.parse_expr_no_gt()?);
                if *self.peek() == Tok::Comma {
                    self.pos += 1;
                    self.skip_nl();
                } else {
                    break;
                }
            }
        }
        if require_one && exprs.is_empty() {
            return Err("printf requires format argument".to_owned());
        }
        let redir = match self.peek() {
            Tok::Gt => {
                self.pos += 1;
                Some(Redir::Trunc(self.parse_expr_no_gt()?))
            }
            Tok::Append => {
                self.pos += 1;
                Some(Redir::Append(self.parse_expr_no_gt()?))
            }
            _ => None,
        };
        Ok((exprs, redir))
    }

    fn parse_expr_list(&mut self, end_tok: Tok) -> Result<Vec<Expr>, String> {
        let mut out = Vec::new();
        if *self.peek() != end_tok {
            loop {
                out.push(self.parse_expr()?);
                if *self.peek() == Tok::Comma {
                    self.pos += 1;
                    self.skip_nl();
                } else {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_assign(true)
    }

    fn parse_expr_no_gt(&mut self) -> Result<Expr, String> {
        self.parse_assign(false)
    }

    fn parse_assign(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let lhs = self.parse_ternary(allow_gt)?;
        let op = match self.peek() {
            Tok::Assign => Some(AssignOp::Set),
            Tok::PlusAssign => Some(AssignOp::Add),
            Tok::MinusAssign => Some(AssignOp::Sub),
            Tok::StarAssign => Some(AssignOp::Mul),
            Tok::SlashAssign => Some(AssignOp::Div),
            Tok::PercentAssign => Some(AssignOp::Mod),
            Tok::CaretAssign => Some(AssignOp::Pow),
            _ => None,
        };
        if let Some(op) = op {
            self.pos += 1;
            let rhs = self.parse_assign(allow_gt)?;
            return Ok(Expr::Assign(Box::new(lhs), op, Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_ternary(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let cond = self.parse_or(allow_gt)?;
        if *self.peek() == Tok::Question {
            self.pos += 1;
            let t = self.parse_expr()?;
            self.expect(&Tok::Colon)?;
            let f = self.parse_ternary(allow_gt)?;
            return Ok(Expr::Ternary(Box::new(cond), Box::new(t), Box::new(f)));
        }
        Ok(cond)
    }

    fn parse_or(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut lhs = self.parse_and(allow_gt)?;
        while *self.peek() == Tok::Or {
            self.pos += 1;
            self.skip_nl();
            let rhs = self.parse_and(allow_gt)?;
            lhs = Expr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut lhs = self.parse_in(allow_gt)?;
        while *self.peek() == Tok::And {
            self.pos += 1;
            self.skip_nl();
            let rhs = self.parse_in(allow_gt)?;
            lhs = Expr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_in(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut lhs = self.parse_match(allow_gt)?;
        while *self.peek() == Tok::In {
            self.pos += 1;
            let Tok::Ident(arr) = self.next() else {
                return Err("expected array name after 'in'".to_owned());
            };
            lhs = Expr::In(vec![lhs], arr);
        }
        Ok(lhs)
    }

    fn parse_match(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut lhs = self.parse_cmp(allow_gt)?;
        loop {
            match self.peek() {
                Tok::Tilde => {
                    self.pos += 1;
                    let rhs = self.parse_cmp(allow_gt)?;
                    lhs = Expr::Binary(BinOp::Match, Box::new(lhs), Box::new(rhs));
                }
                Tok::NotTilde => {
                    self.pos += 1;
                    let rhs = self.parse_cmp(allow_gt)?;
                    lhs = Expr::Binary(BinOp::NotMatch, Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut lhs = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                Tok::Eq => Some(BinOp::Eq),
                Tok::Ne => Some(BinOp::Ne),
                Tok::Lt => Some(BinOp::Lt),
                Tok::Le => Some(BinOp::Le),
                Tok::Gt if allow_gt => Some(BinOp::Gt),
                Tok::Ge => Some(BinOp::Ge),
                _ => None,
            };
            if let Some(op) = op {
                self.pos += 1;
                let rhs = self.parse_concat()?;
                lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn starts_concat(&self) -> bool {
        matches!(
            self.peek(),
            Tok::Ident(_)
                | Tok::Number(_)
                | Tok::Str(_)
                | Tok::Dollar
                | Tok::LParen
                | Tok::Bang
                | Tok::PlusPlus
                | Tok::MinusMinus
        )
    }

    fn parse_concat(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_add()?;
        while self.starts_concat() {
            let rhs = self.parse_add()?;
            lhs = Expr::Concat(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Tok::Plus => {
                    self.pos += 1;
                    lhs = Expr::Binary(BinOp::Add, Box::new(lhs), Box::new(self.parse_mul()?));
                }
                Tok::Minus => {
                    self.pos += 1;
                    lhs = Expr::Binary(BinOp::Sub, Box::new(lhs), Box::new(self.parse_mul()?));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Tok::Star => {
                    self.pos += 1;
                    lhs = Expr::Binary(BinOp::Mul, Box::new(lhs), Box::new(self.parse_unary()?));
                }
                Tok::Slash => {
                    self.pos += 1;
                    lhs = Expr::Binary(BinOp::Div, Box::new(lhs), Box::new(self.parse_unary()?));
                }
                Tok::Percent => {
                    self.pos += 1;
                    lhs = Expr::Binary(BinOp::Mod, Box::new(lhs), Box::new(self.parse_unary()?));
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Tok::Minus => {
                self.pos += 1;
                Ok(Expr::Unary(UnaryOp::Neg, Box::new(self.parse_unary()?)))
            }
            Tok::Plus => {
                self.pos += 1;
                Ok(Expr::Unary(UnaryOp::Pos, Box::new(self.parse_unary()?)))
            }
            Tok::Bang => {
                self.pos += 1;
                Ok(Expr::Unary(UnaryOp::Not, Box::new(self.parse_unary()?)))
            }
            Tok::PlusPlus => {
                self.pos += 1;
                Ok(Expr::PreInc(Box::new(self.parse_unary()?), 1))
            }
            Tok::MinusMinus => {
                self.pos += 1;
                Ok(Expr::PreInc(Box::new(self.parse_unary()?), -1))
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Result<Expr, String> {
        let base = self.parse_postfix()?;
        if *self.peek() == Tok::Caret {
            self.pos += 1;
            let exp = self.parse_unary()?;
            return Ok(Expr::Binary(BinOp::Pow, Box::new(base), Box::new(exp)));
        }
        Ok(base)
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Tok::PlusPlus => {
                    self.pos += 1;
                    expr = Expr::PostInc(Box::new(expr), 1);
                }
                Tok::MinusMinus => {
                    self.pos += 1;
                    expr = Expr::PostInc(Box::new(expr), -1);
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Tok::Number(n) => Ok(Expr::Num(n)),
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::Regex(p) => Ok(Expr::Regex(p)),
            Tok::Dollar => {
                let inner = self.parse_postfix()?;
                Ok(Expr::Field(Box::new(inner)))
            }
            Tok::LParen => {
                let first = self.parse_expr()?;
                if *self.peek() == Tok::Comma {
                    let mut list = vec![first];
                    while *self.peek() == Tok::Comma {
                        self.pos += 1;
                        list.push(self.parse_expr()?);
                    }
                    self.expect(&Tok::RParen)?;
                    self.expect(&Tok::In)?;
                    let Tok::Ident(arr) = self.next() else {
                        return Err("expected array name after 'in'".to_owned());
                    };
                    return Ok(Expr::In(list, arr));
                }
                self.expect(&Tok::RParen)?;
                Ok(first)
            }
            Tok::Ident(name) => {
                if *self.peek() == Tok::LParen {
                    self.pos += 1;
                    let args = self.parse_expr_list(Tok::RParen)?;
                    self.expect(&Tok::RParen)?;
                    Ok(Expr::Call(name, args))
                } else if *self.peek() == Tok::LBracket {
                    self.pos += 1;
                    let idx = self.parse_expr_list(Tok::RBracket)?;
                    self.expect(&Tok::RBracket)?;
                    Ok(Expr::Index(name, idx))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }
}

// ============================================================================
// Runtime / Evaluator
// ============================================================================

#[derive(Clone, Debug, Default)]
struct Val {
    s: String,
    n: f64,
    is_num: bool,
}

impl Val {
    fn from_num(n: f64) -> Self {
        let s = if n.fract() == 0.0 && n.abs() < 1e15 {
            format!("{}", n as i64)
        } else {
            format!("{n}")
        };
        Self { s, n, is_num: true }
    }

    fn from_str(s: String) -> Self {
        let n = parse_awk_num(&s);
        Self { s, n, is_num: false }
    }

    fn as_num(&self) -> f64 {
        if self.is_num {
            self.n
        } else {
            parse_awk_num(&self.s)
        }
    }

    fn as_str(&self) -> &str {
        &self.s
    }

    fn truthy(&self) -> bool {
        if self.is_num {
            self.n != 0.0
        } else {
            !self.s.is_empty()
        }
    }
}

fn parse_awk_num(s: &str) -> f64 {
    let t = s.trim_start();
    let mut end = 0;
    let bytes = t.as_bytes();
    if end < bytes.len() && (bytes[end] == b'+' || bytes[end] == b'-') {
        end += 1;
    }
    let mut saw_digit = false;
    let mut saw_dot = false;
    while end < bytes.len() {
        if bytes[end].is_ascii_digit() {
            saw_digit = true;
            end += 1;
        } else if bytes[end] == b'.' && !saw_dot {
            saw_dot = true;
            end += 1;
        } else {
            break;
        }
    }
    if !saw_digit {
        return 0.0;
    }
    t[..end].parse::<f64>().unwrap_or(0.0)
}

enum Flow {
    None,
    Break,
    Continue,
    Next,
    Exit(i32),
    Return(Val),
}

struct Vm {
    vars: HashMap<String, Val>,
    arrays: HashMap<String, BTreeMap<String, Val>>,
    fields: Vec<String>,
    record: String,
    funcs: HashMap<String, FuncDef>,
    range_active: Vec<bool>,
    out_files: HashMap<String, BufWriter<File>>,
}

impl Vm {
    fn new(fs_val: &str, funcs: HashMap<String, FuncDef>, rule_count: usize) -> Self {
        let mut vars = HashMap::new();
        vars.insert("FS".to_owned(), Val::from_str(fs_val.to_owned()));
        vars.insert("OFS".to_owned(), Val::from_str(" ".to_owned()));
        vars.insert("ORS".to_owned(), Val::from_str("\n".to_owned()));
        vars.insert("RS".to_owned(), Val::from_str("\n".to_owned()));
        vars.insert("SUBSEP".to_owned(), Val::from_str("\x1c".to_owned()));
        vars.insert("NR".to_owned(), Val::from_num(0.0));
        vars.insert("FNR".to_owned(), Val::from_num(0.0));
        vars.insert("NF".to_owned(), Val::from_num(0.0));
        vars.insert("FILENAME".to_owned(), Val::from_str(String::new()));
        Self {
            vars,
            arrays: HashMap::new(),
            fields: Vec::new(),
            record: String::new(),
            funcs,
            range_active: vec![false; rule_count],
            out_files: HashMap::new(),
        }
    }

    fn set_record(&mut self, rec: String) {
        self.record = rec;
        let fs = self
            .vars
            .get("FS")
            .map_or(" ", |v| v.as_str())
            .to_owned();
        self.fields = split_fields(&self.record, &fs);
        self.vars
            .insert("NF".to_owned(), Val::from_num(self.fields.len() as f64));
    }

    fn get_var(&self, name: &str) -> Val {
        self.vars.get(name).cloned().unwrap_or_default()
    }

    fn set_var(&mut self, name: &str, val: Val) {
        self.vars.insert(name.to_owned(), val);
    }

    fn get_field(&self, idx: usize) -> Val {
        if idx == 0 {
            Val::from_str(self.record.clone())
        } else {
            Val::from_str(self.fields.get(idx - 1).cloned().unwrap_or_default())
        }
    }

    fn set_field(&mut self, idx: usize, val: Val) {
        if idx == 0 {
            self.set_record(val.s);
            return;
        }
        if idx > self.fields.len() {
            self.fields.resize(idx, String::new());
            self.vars
                .insert("NF".to_owned(), Val::from_num(self.fields.len() as f64));
        }
        self.fields[idx - 1] = val.s;
        let ofs = self.get_var("OFS").s;
        self.record = self.fields.join(&ofs);
    }

    fn join_subscripts(&mut self, exprs: &[Expr]) -> Result<String, String> {
        let subsep = self.get_var("SUBSEP").s;
        let mut parts = Vec::with_capacity(exprs.len());
        for e in exprs {
            parts.push(self.eval_expr(e)?.s);
        }
        Ok(parts.join(&subsep))
    }

    fn eval_stmts(&mut self, stmts: &[Stmt], out: &mut dyn Write) -> Result<Flow, String> {
        for s in stmts {
            let flow = self.eval_stmt(s, out)?;
            if !matches!(flow, Flow::None) {
                return Ok(flow);
            }
        }
        Ok(Flow::None)
    }

    fn eval_stmt(&mut self, stmt: &Stmt, out: &mut dyn Write) -> Result<Flow, String> {
        match stmt {
            Stmt::Empty => Ok(Flow::None),
            Stmt::Block(list) => self.eval_stmts(list, out),
            Stmt::Expr(e) => {
                let _ = self.eval_expr(e)?;
                Ok(Flow::None)
            }
            Stmt::Print(exprs, redir) => {
                let ofs = self.get_var("OFS").s;
                let ors = self.get_var("ORS").s;
                let line = if exprs.is_empty() {
                    self.record.clone()
                } else {
                    let mut vals = Vec::with_capacity(exprs.len());
                    for e in exprs {
                        vals.push(self.eval_expr(e)?.s);
                    }
                    vals.join(&ofs)
                };
                self.write_output(&format!("{line}{ors}"), redir.as_ref(), out)?;
                Ok(Flow::None)
            }
            Stmt::Printf(exprs, redir) => {
                let fmt = self.eval_expr(&exprs[0])?.s;
                let mut args = Vec::with_capacity(exprs.len() - 1);
                for e in &exprs[1..] {
                    args.push(self.eval_expr(e)?);
                }
                let formatted = format_printf(&fmt, &args);
                self.write_output(&formatted, redir.as_ref(), out)?;
                Ok(Flow::None)
            }
            Stmt::If(cond, t, f) => {
                if self.eval_expr(cond)?.truthy() {
                    self.eval_stmt(t, out)
                } else if let Some(else_s) = f {
                    self.eval_stmt(else_s, out)
                } else {
                    Ok(Flow::None)
                }
            }
            Stmt::While(cond, body) => {
                while self.eval_expr(cond)?.truthy() {
                    match self.eval_stmt(body, out)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::None => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::DoWhile(body, cond) => {
                loop {
                    match self.eval_stmt(body, out)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::None => {}
                        other => return Ok(other),
                    }
                    if !self.eval_expr(cond)?.truthy() {
                        break;
                    }
                }
                Ok(Flow::None)
            }
            Stmt::For(init, cond, step, body) => {
                if let Some(i) = init {
                    let _ = self.eval_expr(i)?;
                }
                loop {
                    if let Some(c) = cond
                        && !self.eval_expr(c)?.truthy()
                    {
                        break;
                    }
                    match self.eval_stmt(body, out)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::None => {}
                        other => return Ok(other),
                    }
                    if let Some(st) = step {
                        let _ = self.eval_expr(st)?;
                    }
                }
                Ok(Flow::None)
            }
            Stmt::ForIn(var, arr, body) => {
                let keys: Vec<String> = self
                    .arrays
                    .get(arr)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                for k in keys {
                    self.set_var(var, Val::from_str(k));
                    match self.eval_stmt(body, out)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::None => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Delete(arr, idx) => {
                if idx.is_empty() {
                    self.arrays.remove(arr);
                } else {
                    let key = self.join_subscripts(idx)?;
                    if let Some(m) = self.arrays.get_mut(arr) {
                        m.remove(&key);
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Next => Ok(Flow::Next),
            Stmt::Exit(e) => {
                let code = match e {
                    Some(ex) => self.eval_expr(ex)?.as_num() as i32,
                    None => 0,
                };
                Ok(Flow::Exit(code))
            }
            Stmt::Return(e) => {
                let val = match e {
                    Some(ex) => self.eval_expr(ex)?,
                    None => Val::default(),
                };
                Ok(Flow::Return(val))
            }
        }
    }

    fn write_output(
        &mut self,
        text: &str,
        redir: Option<&Redir>,
        stdout: &mut dyn Write,
    ) -> Result<(), String> {
        match redir {
            None => stdout.write_all(text.as_bytes()).map_err(|e| e.to_string()),
            Some(Redir::Trunc(path_e)) => {
                let path = self.eval_expr(path_e)?.s;
                if !self.out_files.contains_key(&path) {
                    let f = File::create(&path).map_err(|e| format!("{path}: {e}"))?;
                    self.out_files.insert(path.clone(), BufWriter::new(f));
                }
                if let Some(w) = self.out_files.get_mut(&path) {
                    w.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            Some(Redir::Append(path_e)) => {
                let path = self.eval_expr(path_e)?.s;
                if !self.out_files.contains_key(&path) {
                    let f = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .map_err(|e| format!("{path}: {e}"))?;
                    self.out_files.insert(path.clone(), BufWriter::new(f));
                }
                if let Some(w) = self.out_files.get_mut(&path) {
                    w.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<Val, String> {
        match expr {
            Expr::Num(n) => Ok(Val::from_num(*n)),
            Expr::Str(s) => Ok(Val::from_str(s.clone())),
            Expr::Regex(pat) => {
                let re = Regex::new(pat).map_err(|e| format!("bad regex '{pat}': {e}"))?;
                Ok(Val::from_num(if re.is_match(&self.record) { 1.0 } else { 0.0 }))
            }
            Expr::Var(name) => Ok(self.get_var(name)),
            Expr::Field(idx_e) => {
                let idx = self.eval_expr(idx_e)?.as_num().max(0.0) as usize;
                Ok(self.get_field(idx))
            }
            Expr::Index(arr, idx) => {
                let key = self.join_subscripts(idx)?;
                Ok(self
                    .arrays
                    .get(arr)
                    .and_then(|m| m.get(&key))
                    .cloned()
                    .unwrap_or_default())
            }
            Expr::Assign(lhs, op, rhs) => {
                let rval = self.eval_expr(rhs)?;
                let new_val = match op {
                    AssignOp::Set => rval,
                    _ => {
                        let cur = self.eval_expr(lhs)?;
                        let a = cur.as_num();
                        let b = rval.as_num();
                        let res = match op {
                            AssignOp::Add => a + b,
                            AssignOp::Sub => a - b,
                            AssignOp::Mul => a * b,
                            AssignOp::Div => a / b,
                            AssignOp::Mod => a % b,
                            AssignOp::Pow => a.powf(b),
                            AssignOp::Set => unreachable!(),
                        };
                        Val::from_num(res)
                    }
                };
                self.assign_lvalue(lhs, new_val.clone())?;
                Ok(new_val)
            }
            Expr::PreInc(lhs, delta) => {
                let cur = self.eval_expr(lhs)?.as_num();
                let next = Val::from_num(cur + f64::from(*delta));
                self.assign_lvalue(lhs, next.clone())?;
                Ok(next)
            }
            Expr::PostInc(lhs, delta) => {
                let cur = self.eval_expr(lhs)?;
                let next = Val::from_num(cur.as_num() + f64::from(*delta));
                self.assign_lvalue(lhs, next)?;
                Ok(Val::from_num(cur.as_num()))
            }
            Expr::Unary(op, e) => {
                let v = self.eval_expr(e)?;
                match op {
                    UnaryOp::Neg => Ok(Val::from_num(-v.as_num())),
                    UnaryOp::Pos => Ok(Val::from_num(v.as_num())),
                    UnaryOp::Not => Ok(Val::from_num(if v.truthy() { 0.0 } else { 1.0 })),
                }
            }
            Expr::Concat(a, b) => {
                let av = self.eval_expr(a)?;
                let bv = self.eval_expr(b)?;
                Ok(Val::from_str(format!("{}{}", av.s, bv.s)))
            }
            Expr::Ternary(c, t, f) => {
                if self.eval_expr(c)?.truthy() {
                    self.eval_expr(t)
                } else {
                    self.eval_expr(f)
                }
            }
            Expr::In(keys, arr) => {
                let key = self.join_subscripts(keys)?;
                let present = self.arrays.get(arr).is_some_and(|m| m.contains_key(&key));
                Ok(Val::from_num(if present { 1.0 } else { 0.0 }))
            }
            Expr::Binary(op, lhs, rhs) => self.eval_binary(*op, lhs, rhs),
            Expr::Call(name, args) => self.eval_call(name, args),
        }
    }

    fn assign_lvalue(&mut self, lhs: &Expr, val: Val) -> Result<(), String> {
        match lhs {
            Expr::Var(name) => {
                self.set_var(name, val);
                Ok(())
            }
            Expr::Field(idx_e) => {
                let idx = self.eval_expr(idx_e)?.as_num().max(0.0) as usize;
                self.set_field(idx, val);
                Ok(())
            }
            Expr::Index(arr, idx) => {
                let key = self.join_subscripts(idx)?;
                self.arrays.entry(arr.clone()).or_default().insert(key, val);
                Ok(())
            }
            _ => Err("invalid assignment target".to_owned()),
        }
    }

    fn eval_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr) -> Result<Val, String> {
        match op {
            BinOp::And => {
                let l = self.eval_expr(lhs)?;
                if !l.truthy() {
                    return Ok(Val::from_num(0.0));
                }
                let r = self.eval_expr(rhs)?;
                return Ok(Val::from_num(if r.truthy() { 1.0 } else { 0.0 }));
            }
            BinOp::Or => {
                let l = self.eval_expr(lhs)?;
                if l.truthy() {
                    return Ok(Val::from_num(1.0));
                }
                let r = self.eval_expr(rhs)?;
                return Ok(Val::from_num(if r.truthy() { 1.0 } else { 0.0 }));
            }
            BinOp::Match | BinOp::NotMatch => {
                let l = self.eval_expr(lhs)?;
                let pat = match rhs {
                    Expr::Regex(p) => p.clone(),
                    other => self.eval_expr(other)?.s,
                };
                let re = Regex::new(&pat).map_err(|e| format!("bad regex '{pat}': {e}"))?;
                let matched = re.is_match(&l.s);
                let out = if matches!(op, BinOp::Match) {
                    matched
                } else {
                    !matched
                };
                return Ok(Val::from_num(if out { 1.0 } else { 0.0 }));
            }
            _ => {}
        }

        let l = self.eval_expr(lhs)?;
        let r = self.eval_expr(rhs)?;
        let res = match op {
            BinOp::Add => l.as_num() + r.as_num(),
            BinOp::Sub => l.as_num() - r.as_num(),
            BinOp::Mul => l.as_num() * r.as_num(),
            BinOp::Div => l.as_num() / r.as_num(),
            BinOp::Mod => l.as_num() % r.as_num(),
            BinOp::Pow => l.as_num().powf(r.as_num()),
            BinOp::Eq => bool_num(cmp_vals(&l, &r).is_eq()),
            BinOp::Ne => bool_num(cmp_vals(&l, &r).is_ne()),
            BinOp::Lt => bool_num(cmp_vals(&l, &r).is_lt()),
            BinOp::Le => bool_num(cmp_vals(&l, &r).is_le()),
            BinOp::Gt => bool_num(cmp_vals(&l, &r).is_gt()),
            BinOp::Ge => bool_num(cmp_vals(&l, &r).is_ge()),
            BinOp::And | BinOp::Or | BinOp::Match | BinOp::NotMatch => unreachable!(),
        };
        Ok(Val::from_num(res))
    }

    fn eval_call(&mut self, name: &str, args: &[Expr]) -> Result<Val, String> {
        match name {
            "length" => {
                if args.is_empty() {
                    Ok(Val::from_num(self.record.chars().count() as f64))
                } else if let [Expr::Var(arr_name)] = args
                    && self.arrays.contains_key(arr_name)
                {
                    Ok(Val::from_num(self.arrays[arr_name].len() as f64))
                } else {
                    let s = self.eval_expr(&args[0])?.s;
                    Ok(Val::from_num(s.chars().count() as f64))
                }
            }
            "substr" => {
                let s = self.eval_expr(&args[0])?.s;
                let start = (self.eval_expr(&args[1])?.as_num().max(1.0) as usize) - 1;
                let chars: Vec<char> = s.chars().collect();
                if start >= chars.len() {
                    return Ok(Val::from_str(String::new()));
                }
                let len = if args.len() >= 3 {
                    self.eval_expr(&args[2])?.as_num().max(0.0) as usize
                } else {
                    chars.len() - start
                };
                let end = (start + len).min(chars.len());
                Ok(Val::from_str(chars[start..end].iter().collect()))
            }
            "index" => {
                let hay = self.eval_expr(&args[0])?.s;
                let needle = self.eval_expr(&args[1])?.s;
                let pos = hay
                    .find(&needle)
                    .map_or(0, |b| hay[..b].chars().count() + 1);
                Ok(Val::from_num(pos as f64))
            }
            "tolower" => Ok(Val::from_str(self.eval_expr(&args[0])?.s.to_lowercase())),
            "toupper" => Ok(Val::from_str(self.eval_expr(&args[0])?.s.to_uppercase())),
            "int" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().trunc())),
            "sqrt" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().sqrt())),
            "sin" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().sin())),
            "cos" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().cos())),
            "log" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().ln())),
            "exp" => Ok(Val::from_num(self.eval_expr(&args[0])?.as_num().exp())),
            "sprintf" => {
                let fmt = self.eval_expr(&args[0])?.s;
                let mut vals = Vec::with_capacity(args.len() - 1);
                for a in &args[1..] {
                    vals.push(self.eval_expr(a)?);
                }
                Ok(Val::from_str(format_printf(&fmt, &vals)))
            }
            "split" => {
                let s = self.eval_expr(&args[0])?.s;
                let Expr::Var(arr_name) = &args[1] else {
                    return Err("split: second argument must be array".to_owned());
                };
                let sep = if args.len() >= 3 {
                    match &args[2] {
                        Expr::Regex(p) => p.clone(),
                        e => self.eval_expr(e)?.s,
                    }
                } else {
                    self.get_var("FS").s
                };
                let parts = split_fields(&s, &sep);
                let count = parts.len();
                let map = self.arrays.entry(arr_name.clone()).or_default();
                map.clear();
                for (idx, p) in parts.into_iter().enumerate() {
                    map.insert((idx + 1).to_string(), Val::from_str(p));
                }
                Ok(Val::from_num(count as f64))
            }
            "sub" | "gsub" => {
                let pat = match &args[0] {
                    Expr::Regex(p) => p.clone(),
                    e => self.eval_expr(e)?.s,
                };
                let rep = self.eval_expr(&args[1])?.s;
                let target_expr = args.get(2).cloned().unwrap_or(Expr::Field(Box::new(Expr::Num(0.0))));
                let target_str = self.eval_expr(&target_expr)?.s;
                let re = Regex::new(&pat).map_err(|e| format!("bad regex '{pat}': {e}"))?;
                let mut count = 0usize;
                let replaced = if name == "gsub" {
                    re.replace_all(&target_str, |caps: &regex::Captures<'_>| {
                        count += 1;
                        expand_awk_rep(&rep, caps.get(0).map_or("", |m| m.as_str()))
                    })
                    .into_owned()
                } else {
                    re.replace(&target_str, |caps: &regex::Captures<'_>| {
                        count += 1;
                        expand_awk_rep(&rep, caps.get(0).map_or("", |m| m.as_str()))
                    })
                    .into_owned()
                };
                self.assign_lvalue(&target_expr, Val::from_str(replaced))?;
                Ok(Val::from_num(count as f64))
            }
            "match" => {
                let s = self.eval_expr(&args[0])?.s;
                let pat = match &args[1] {
                    Expr::Regex(p) => p.clone(),
                    e => self.eval_expr(e)?.s,
                };
                let re = Regex::new(&pat).map_err(|e| format!("bad regex '{pat}': {e}"))?;
                if let Some(m) = re.find(&s) {
                    let rstart = s[..m.start()].chars().count() + 1;
                    let rlen = m.as_str().chars().count();
                    self.set_var("RSTART", Val::from_num(rstart as f64));
                    self.set_var("RLENGTH", Val::from_num(rlen as f64));
                    Ok(Val::from_num(rstart as f64))
                } else {
                    self.set_var("RSTART", Val::from_num(0.0));
                    self.set_var("RLENGTH", Val::from_num(-1.0));
                    Ok(Val::from_num(0.0))
                }
            }
            _ => {
                let Some(fdef) = self.funcs.get(name).cloned() else {
                    return Err(format!("undefined function '{name}'"));
                };
                let mut evaluated = Vec::with_capacity(args.len());
                for a in args {
                    evaluated.push(self.eval_expr(a)?);
                }
                let saved_vars = self.vars.clone();
                for (idx, p) in fdef.params.iter().enumerate() {
                    let v = evaluated.get(idx).cloned().unwrap_or_default();
                    self.vars.insert(p.clone(), v);
                }
                let mut sink = io::sink();
                let flow = self.eval_stmts(&fdef.body, &mut sink)?;
                // Restore only parameter shadows; keep global mutations
                for p in &fdef.params {
                    if let Some(orig) = saved_vars.get(p) {
                        self.vars.insert(p.clone(), orig.clone());
                    } else {
                        self.vars.remove(p);
                    }
                }
                match flow {
                    Flow::Return(v) => Ok(v),
                    _ => Ok(Val::default()),
                }
            }
        }
    }
}



fn expand_awk_rep(rep: &str, matched: &str) -> String {
    let mut out = String::with_capacity(rep.len());
    let chars: Vec<char> = rep.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            out.push(chars[i + 1]);
            i += 2;
        } else if chars[i] == '&' {
            out.push_str(matched);
            i += 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn split_fields(rec: &str, fs: &str) -> Vec<String> {
    if rec.is_empty() {
        return Vec::new();
    }
    if fs == " " {
        rec.split_whitespace().map(str::to_owned).collect()
    } else if fs.chars().count() == 1 {
        let sep = fs.chars().next().unwrap_or(' ');
        rec.split(sep).map(str::to_owned).collect()
    } else if let Ok(re) = Regex::new(fs) {
        re.split(rec).map(str::to_owned).collect()
    } else {
        rec.split(fs).map(str::to_owned).collect()
    }
}

fn bool_num(b: bool) -> f64 {
    if b { 1.0 } else { 0.0 }
}

fn cmp_vals(l: &Val, r: &Val) -> std::cmp::Ordering {
    if l.is_num && r.is_num {
        l.n.partial_cmp(&r.n).unwrap_or(std::cmp::Ordering::Equal)
    } else if is_numeric_str(&l.s) && is_numeric_str(&r.s) {
        l.as_num()
            .partial_cmp(&r.as_num())
            .unwrap_or(std::cmp::Ordering::Equal)
    } else {
        l.s.cmp(&r.s)
    }
}

fn is_numeric_str(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.parse::<f64>().is_ok()
}

fn format_printf(fmt: &str, args: &[Val]) -> String {
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    let mut arg_idx = 0;

    while i < chars.len() {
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
        while i < chars.len() && (chars[i] == '-' || chars[i] == '0' || chars[i] == '+') {
            if chars[i] == '-' {
                left_align = true;
            } else if chars[i] == '0' {
                zero_pad = true;
            }
            i += 1;
        }
        let mut width: Option<usize> = None;
        let w_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i > w_start {
            width = chars[w_start..i].iter().collect::<String>().parse().ok();
        }
        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let p_start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            prec = Some(
                chars[p_start..i]
                    .iter()
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0),
            );
        }
        let spec = chars.get(i).copied().unwrap_or('s');
        if i < chars.len() {
            i += 1;
        }
        let val = args.get(arg_idx).cloned().unwrap_or_default();
        arg_idx += 1;

        let raw = match spec {
            'd' | 'i' => format!("{}", val.as_num() as i64),
            'u' => format!("{}", val.as_num().max(0.0) as u64),
            'x' => format!("{:x}", val.as_num() as i64),
            'X' => format!("{:X}", val.as_num() as i64),
            'o' => format!("{:o}", val.as_num() as i64),
            'f' => format!("{:.1$}", val.as_num(), prec.unwrap_or(6)),
            'e' => format!("{:.1$e}", val.as_num(), prec.unwrap_or(6)),
            'g' => format!("{}", val.as_num()),
            'c' => {
                if val.is_num {
                    char::from_u32(val.as_num() as u32)
                        .map_or_else(String::new, |c| c.to_string())
                } else {
                    val.s.chars().next().map_or_else(String::new, |c| c.to_string())
                }
            }
            's' => match prec {
                Some(p) => val.s.chars().take(p).collect(),
                None => val.s.clone(),
            },
            other => format!("%{other}"),
        };

        if let Some(w) = width
            && raw.len() < w
        {
            let pad_char = if zero_pad && !left_align && spec != 's' {
                '0'
            } else {
                ' '
            };
            let pad = pad_char.to_string().repeat(w - raw.len());
            if left_align {
                out.push_str(&raw);
                out.push_str(&pad);
            } else {
                out.push_str(&pad);
                out.push_str(&raw);
            }
        } else {
            out.push_str(&raw);
        }
    }
    out
}

fn unescape_fs(raw: &str) -> String {
    match raw {
        "\\t" => "\t".to_owned(),
        "\\n" => "\n".to_owned(),
        other => other.to_owned(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut fs_opt = " ".to_owned();
    let mut vars_init: Vec<(String, String)> = Vec::new();
    let mut prog_parts: Vec<String> = Vec::new();
    let mut inputs: Vec<String> = Vec::new();
    let mut have_prog_file = false;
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
            println!("Usage: awk [-F fs] [-v var=val] [-f progfile | 'program'] [file...]");
            return ExitCode::SUCCESS;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            if let Some(v) = arg.strip_prefix("-F") {
                let val = if v.is_empty() {
                    i += 1;
                    let Some(next) = args.get(i) else {
                        eprintln!("awk: option '-F' requires an argument");
                        return ExitCode::from(2);
                    };
                    next.clone()
                } else {
                    v.to_owned()
                };
                fs_opt = unescape_fs(&val);
            } else if let Some(v) = arg.strip_prefix("-v") {
                let assign = if v.is_empty() {
                    i += 1;
                    let Some(next) = args.get(i) else {
                        eprintln!("awk: option '-v' requires an argument");
                        return ExitCode::from(2);
                    };
                    next.clone()
                } else {
                    v.to_owned()
                };
                if let Some((k, val)) = assign.split_once('=') {
                    vars_init.push((k.to_owned(), val.to_owned()));
                } else {
                    eprintln!("awk: invalid -v assignment '{assign}'");
                    return ExitCode::from(2);
                }
            } else if let Some(v) = arg.strip_prefix("-f") {
                let path = if v.is_empty() {
                    i += 1;
                    let Some(next) = args.get(i) else {
                        eprintln!("awk: option '-f' requires an argument");
                        return ExitCode::from(2);
                    };
                    next.clone()
                } else {
                    v.to_owned()
                };
                match fs::read_to_string(&path) {
                    Ok(src) => {
                        prog_parts.push(src);
                        have_prog_file = true;
                    }
                    Err(e) => {
                        eprintln!("awk: {path}: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                eprintln!("awk: unknown option '{arg}'");
                return ExitCode::from(2);
            }
            i += 1;
            continue;
        }

        if !have_prog_file && prog_parts.is_empty() {
            prog_parts.push(arg.clone());
        } else {
            inputs.push(arg.clone());
        }
        i += 1;
    }

    if prog_parts.is_empty() {
        eprintln!("awk: no program given");
        return ExitCode::from(2);
    }

    let program_src = prog_parts.join("\n");
    let toks = match tokenize(&program_src) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("awk: syntax error: {e}");
            return ExitCode::from(2);
        }
    };
    let mut parser = Parser::new(toks);
    let program = match parser.parse_program() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("awk: parse error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut vm = Vm::new(&fs_opt, program.funcs, program.rules.len());
    for (k, v) in vars_init {
        vm.set_var(&k, Val::from_str(v));
    }

    let mut out = BufWriter::new(io::stdout());
    let mut exit_code: Option<i32> = None;

    for b in &program.begins {
        match vm.eval_stmts(b, &mut out) {
            Ok(Flow::Exit(c)) => {
                exit_code = Some(c);
                break;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("awk: {e}");
                return ExitCode::from(2);
            }
        }
    }

    let has_record_work = !program.rules.is_empty() || !program.ends.is_empty();
    if exit_code.is_none() && has_record_work && (!program.rules.is_empty() || !inputs.is_empty())
    {
        if inputs.is_empty() {
            inputs.push("-".to_owned());
        }
        let mut nr = 0usize;
        'files: for inp in &inputs {
            if let Some((k, v)) = inp.split_once('=')
                && !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                vm.set_var(k, Val::from_str(v.to_owned()));
                continue;
            }
            vm.set_var("FILENAME", Val::from_str(inp.clone()));
            vm.set_var("FNR", Val::from_num(0.0));

            let reader: Box<dyn BufRead> = if inp == "-" {
                Box::new(BufReader::new(io::stdin()))
            } else {
                match File::open(inp) {
                    Ok(f) => Box::new(BufReader::new(f)),
                    Err(e) => {
                        eprintln!("awk: {inp}: {e}");
                        return ExitCode::from(2);
                    }
                }
            };

            let mut fnr = 0usize;
            for line_res in reader.lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("awk: {e}");
                        return ExitCode::from(2);
                    }
                };
                nr += 1;
                fnr += 1;
                vm.set_var("NR", Val::from_num(nr as f64));
                vm.set_var("FNR", Val::from_num(fnr as f64));
                vm.set_record(line);

                for (r_idx, rule) in program.rules.iter().enumerate() {
                    let matched = match &rule.pattern {
                        Pattern::Always => true,
                        Pattern::Expr(e) => match vm.eval_expr(e) {
                            Ok(v) => v.truthy(),
                            Err(err) => {
                                eprintln!("awk: {err}");
                                return ExitCode::from(2);
                            }
                        },
                        Pattern::Range(s, e) => {
                            if vm.range_active[r_idx] {
                                let end_hit = match vm.eval_expr(e) {
                                    Ok(v) => v.truthy(),
                                    Err(err) => {
                                        eprintln!("awk: {err}");
                                        return ExitCode::from(2);
                                    }
                                };
                                if end_hit {
                                    vm.range_active[r_idx] = false;
                                }
                                true
                            } else {
                                let start_hit = match vm.eval_expr(s) {
                                    Ok(v) => v.truthy(),
                                    Err(err) => {
                                        eprintln!("awk: {err}");
                                        return ExitCode::from(2);
                                    }
                                };
                                if start_hit {
                                    let end_hit = match vm.eval_expr(e) {
                                        Ok(v) => v.truthy(),
                                        Err(err) => {
                                            eprintln!("awk: {err}");
                                            return ExitCode::from(2);
                                        }
                                    };
                                    vm.range_active[r_idx] = !end_hit;
                                    true
                                } else {
                                    false
                                }
                            }
                        }
                    };

                    if matched {
                        match vm.eval_stmts(&rule.action, &mut out) {
                            Ok(Flow::Next) => break,
                            Ok(Flow::Exit(c)) => {
                                exit_code = Some(c);
                                break 'files;
                            }
                            Ok(_) => {}
                            Err(err) => {
                                eprintln!("awk: {err}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                }
            }
        }
    }

    if exit_code.is_none() {
        for e_block in &program.ends {
            match vm.eval_stmts(e_block, &mut out) {
                Ok(Flow::Exit(c)) => {
                    exit_code = Some(c);
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    eprintln!("awk: {err}");
                    return ExitCode::from(2);
                }
            }
        }
    }

    let _ = out.flush();
    for (_, mut w) in vm.out_files {
        let _ = w.flush();
    }
    let code = exit_code.unwrap_or(0);
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}
