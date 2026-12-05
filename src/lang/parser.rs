//! Lexer and recursive-descent parser for the target language.

use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Ident(String),
    Int(i64),
    Str(Vec<u8>),
    Punct(&'static str),
    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompileError {
    pub line: u32,
    pub msg: String,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

fn err<T>(line: u32, msg: impl Into<String>) -> Result<T, CompileError> {
    Err(CompileError {
        line,
        msg: msg.into(),
    })
}

const PUNCTS: [&str; 29] = [
    "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "(", ")", "{", "}", "[", "]", ",", ";", "=",
    "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "!", "~",
];

pub fn lex(src: &str) -> Result<Vec<(Tok, u32)>, CompileError> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut line = 1u32;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let start = i;
            let (radix, digits_from) = if c == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
                (16, i + 2)
            } else {
                (10, i)
            };
            i = digits_from;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let text: String = src[digits_from..i].chars().filter(|&c| c != '_').collect();
            match i64::from_str_radix(&text, radix) {
                Ok(v) => out.push((Tok::Int(v), line)),
                Err(_) => return err(line, format!("bad number '{}'", &src[start..i])),
            }
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push((Tok::Ident(src[start..i].to_string()), line));
        } else if c == b'\'' || c == b'"' {
            let quote = c;
            i += 1;
            let mut s = Vec::new();
            loop {
                let Some(&ch) = b.get(i) else {
                    return err(line, "unterminated literal");
                };
                i += 1;
                if ch == quote {
                    break;
                }
                if ch == b'\n' {
                    return err(line, "newline in literal");
                }
                if ch == b'\\' {
                    let Some(&e) = b.get(i) else {
                        return err(line, "bad escape");
                    };
                    i += 1;
                    s.push(match e {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'0' => 0,
                        b'x' => {
                            let h = src
                                .get(i..i + 2)
                                .and_then(|h| u8::from_str_radix(h, 16).ok());
                            i += 2;
                            match h {
                                Some(v) => v,
                                None => return err(line, "bad \\x escape"),
                            }
                        }
                        other => other,
                    });
                } else {
                    s.push(ch);
                }
            }
            if quote == b'\'' {
                if s.len() != 1 {
                    return err(line, "character literal must hold one byte");
                }
                out.push((Tok::Int(s[0] as i64), line));
            } else {
                out.push((Tok::Str(s), line));
            }
        } else {
            match PUNCTS.iter().find(|p| src[i..].starts_with(**p)) {
                Some(p) => {
                    out.push((Tok::Punct(p), line));
                    i += p.len();
                }
                None => return err(line, format!("unexpected character '{}'", c as char)),
            }
        }
    }
    out.push((Tok::Eof, line));
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinOp {
    pub fn is_cmp(self) -> bool {
        matches!(
            self,
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
        )
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int(i64),
    Str(Vec<u8>),
    Var(String),
    Index(Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    BitNot(Box<Expr>),
    AndAnd(Box<Expr>, Box<Expr>),
    OrOr(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
pub enum StmtKind {
    Let(String, Expr),
    Assign(String, Expr),
    AssignIndex(String, Expr, Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    While(Expr, Vec<Stmt>),
    Return(Option<Expr>),
    Assert(Expr),
    Break,
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub struct Stmt {
    pub line: u32,
    pub kind: StmtKind,
}

#[derive(Debug, Clone)]
pub struct Func {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
    pub line: u32,
}

struct Parser {
    toks: Vec<(Tok, u32)>,
    pos: usize,
    /// Depth of the syntax tree being built. The parser, the compiler and
    /// the destructor of the tree all recurse over it, so it is bounded.
    depth: usize,
}

/// Deepest nesting of blocks and expressions a program may have.
pub const MAX_NESTING: usize = 200;

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos].0
    }
    fn line(&self) -> u32 {
        self.toks[self.pos].1
    }
    fn bump(&mut self) -> Tok {
        let t = self.toks[self.pos].0.clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn is(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::Punct(q) if *q == p)
    }
    fn is_kw(&self, k: &str) -> bool {
        matches!(self.peek(), Tok::Ident(s) if s == k)
    }
    fn eat(&mut self, p: &str) -> bool {
        if self.is(p) {
            self.bump();
            true
        } else {
            false
        }
    }
    fn expect(&mut self, p: &str) -> Result<(), CompileError> {
        if self.eat(p) {
            Ok(())
        } else {
            err(
                self.line(),
                format!("expected '{p}', found {:?}", self.peek()),
            )
        }
    }
    fn deeper(&mut self) -> Result<(), CompileError> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return err(self.line(), "nesting too deep");
        }
        Ok(())
    }

    fn ident(&mut self) -> Result<String, CompileError> {
        match self.bump() {
            Tok::Ident(s) if !is_keyword(&s) => Ok(s),
            t => err(self.line(), format!("expected a name, found {t:?}")),
        }
    }

    fn func(&mut self) -> Result<Func, CompileError> {
        let line = self.line();
        if !self.is_kw("fn") {
            return err(line, "expected 'fn'");
        }
        self.bump();
        let name = self.ident()?;
        self.expect("(")?;
        let mut params = Vec::new();
        if !self.is(")") {
            loop {
                params.push(self.ident()?);
                if !self.eat(",") {
                    break;
                }
            }
        }
        self.expect(")")?;
        let body = self.block()?;
        Ok(Func {
            name,
            params,
            body,
            line,
        })
    }

    fn block(&mut self) -> Result<Vec<Stmt>, CompileError> {
        self.expect("{")?;
        self.deeper()?;
        let mut out = Vec::new();
        while !self.is("}") {
            if *self.peek() == Tok::Eof {
                return err(self.line(), "unclosed block");
            }
            out.push(self.stmt()?);
        }
        self.bump();
        self.depth -= 1;
        Ok(out)
    }

    fn stmt(&mut self) -> Result<Stmt, CompileError> {
        let line = self.line();
        let kind = if self.is_kw("let") {
            self.bump();
            let name = self.ident()?;
            self.expect("=")?;
            let e = self.expr()?;
            self.expect(";")?;
            StmtKind::Let(name, e)
        } else if self.is_kw("if") {
            return self.if_stmt();
        } else if self.is_kw("while") {
            self.bump();
            let c = self.expr()?;
            let body = self.block()?;
            StmtKind::While(c, body)
        } else if self.is_kw("return") {
            self.bump();
            let e = if self.is(";") {
                None
            } else {
                Some(self.expr()?)
            };
            self.expect(";")?;
            StmtKind::Return(e)
        } else if self.is_kw("assert") {
            self.bump();
            self.expect("(")?;
            let e = self.expr()?;
            self.expect(")")?;
            self.expect(";")?;
            StmtKind::Assert(e)
        } else if self.is_kw("break") {
            self.bump();
            self.expect(";")?;
            StmtKind::Break
        } else {
            let e = self.expr()?;
            let kind = if self.eat("=") {
                let v = self.expr()?;
                match e {
                    Expr::Var(n) => StmtKind::Assign(n, v),
                    Expr::Index(a, i) => match *a {
                        Expr::Var(n) => StmtKind::AssignIndex(n, *i, v),
                        _ => return err(line, "can only assign into a named array"),
                    },
                    _ => return err(line, "invalid assignment target"),
                }
            } else {
                StmtKind::Expr(e)
            };
            self.expect(";")?;
            kind
        };
        Ok(Stmt { line, kind })
    }

    fn if_stmt(&mut self) -> Result<Stmt, CompileError> {
        let line = self.line();
        self.bump();
        let c = self.expr()?;
        let then = self.block()?;
        let els = if self.is_kw("else") {
            self.bump();
            if self.is_kw("if") {
                self.deeper()?;
                let chained = self.if_stmt()?;
                self.depth -= 1;
                vec![chained]
            } else {
                self.block()?
            }
        } else {
            Vec::new()
        };
        Ok(Stmt {
            line,
            kind: StmtKind::If(c, then, els),
        })
    }

    fn expr(&mut self) -> Result<Expr, CompileError> {
        self.binary(0)
    }

    fn binary(&mut self, level: usize) -> Result<Expr, CompileError> {
        const LEVELS: [&[&str]; 9] = [
            &["||"],
            &["&&"],
            &["==", "!=", "<", "<=", ">", ">="],
            &["|"],
            &["^"],
            &["&"],
            &["<<", ">>"],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut lhs = self.binary(level + 1)?;
        let entered = self.depth;
        loop {
            let op = match self.peek() {
                Tok::Punct(p) if LEVELS[level].contains(p) => *p,
                _ => {
                    self.depth = entered;
                    return Ok(lhs);
                }
            };
            self.bump();
            // `a + b + c` nests to the left: every operator adds a level.
            self.deeper()?;
            let rhs = self.binary(level + 1)?;
            let (l, r) = (Box::new(lhs), Box::new(rhs));
            lhs = match op {
                "||" => Expr::OrOr(l, r),
                "&&" => Expr::AndAnd(l, r),
                _ => {
                    let b = match op {
                        "==" => BinOp::Eq,
                        "!=" => BinOp::Ne,
                        "<" => BinOp::Lt,
                        "<=" => BinOp::Le,
                        ">" => BinOp::Gt,
                        ">=" => BinOp::Ge,
                        "|" => BinOp::Or,
                        "^" => BinOp::Xor,
                        "&" => BinOp::And,
                        "<<" => BinOp::Shl,
                        ">>" => BinOp::Shr,
                        "+" => BinOp::Add,
                        "-" => BinOp::Sub,
                        "*" => BinOp::Mul,
                        "/" => BinOp::Div,
                        _ => BinOp::Rem,
                    };
                    Expr::Bin(b, l, r)
                }
            };
            // Comparisons do not chain.
            if level == 2 && matches!(self.peek(), Tok::Punct(p) if LEVELS[2].contains(p)) {
                return err(self.line(), "comparisons cannot be chained");
            }
        }
    }

    fn unary(&mut self) -> Result<Expr, CompileError> {
        self.deeper()?;
        let entered = self.depth;
        let e = self.unary_inner()?;
        self.depth = entered - 1;
        Ok(e)
    }

    fn unary_inner(&mut self) -> Result<Expr, CompileError> {
        if self.eat("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.eat("!") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.eat("~") {
            return Ok(Expr::BitNot(Box::new(self.unary()?)));
        }
        let mut e = self.primary()?;
        while self.eat("[") {
            // `a[1][2][3]` nests to the left as well.
            self.deeper()?;
            let i = self.expr()?;
            self.expect("]")?;
            e = Expr::Index(Box::new(e), Box::new(i));
        }
        Ok(e)
    }

    fn primary(&mut self) -> Result<Expr, CompileError> {
        let line = self.line();
        match self.bump() {
            Tok::Int(v) => Ok(Expr::Int(v)),
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::Punct("(") => {
                let e = self.expr()?;
                self.expect(")")?;
                Ok(e)
            }
            Tok::Ident(name) if !is_keyword(&name) => {
                if self.eat("(") {
                    let mut args = Vec::new();
                    if !self.is(")") {
                        loop {
                            args.push(self.expr()?);
                            if !self.eat(",") {
                                break;
                            }
                        }
                    }
                    self.expect(")")?;
                    Ok(Expr::Call(name, args))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            t => err(line, format!("unexpected {t:?}")),
        }
    }
}

fn is_keyword(s: &str) -> bool {
    matches!(
        s,
        "fn" | "let" | "if" | "else" | "while" | "return" | "assert" | "break"
    )
}

pub fn parse(src: &str) -> Result<Vec<Func>, CompileError> {
    let toks = lex(src)?;
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
    };
    let mut funcs = Vec::new();
    while *p.peek() != Tok::Eof {
        funcs.push(p.func()?);
    }
    Ok(funcs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_literals() {
        let t = lex("0x1F 'A' \"a\\x00b\" 1_000").unwrap();
        assert_eq!(t[0].0, Tok::Int(31));
        assert_eq!(t[1].0, Tok::Int(65));
        assert_eq!(t[2].0, Tok::Str(vec![b'a', 0, b'b']));
        assert_eq!(t[3].0, Tok::Int(1000));
    }

    #[test]
    fn rejects_chained_comparison() {
        assert!(parse("fn main(i) { return 1 < 2 < 3; }").is_err());
    }

    #[test]
    fn reports_line_of_error() {
        let e = parse("fn main(i) {\n let x = ;\n}").unwrap_err();
        assert_eq!(e.line, 2);
    }
}
