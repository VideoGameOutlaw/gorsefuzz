//! Compiles the syntax tree to instrumented bytecode.
//!
//! Instrumentation is inserted the way a compiler pass would: a `Cov` op at the
//! start of every basic block that a branch can reach (function entry, both arms
//! of an `if`, loop body and loop exit, the right side of `&&` and `||`), and
//! every comparison gets a site number for CmpLog.

use super::parser::{BinOp, CompileError, Expr, Func, StmtKind, parse};
use crate::coverage::MAP_SIZE;
use crate::rng::splitmix64;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    Len,
    Bytes,
    Slice,
    U16le,
    U16be,
    U32le,
    U32be,
    Crc32,
}

impl Builtin {
    fn lookup(name: &str) -> Option<(Builtin, usize)> {
        Some(match name {
            "len" => (Builtin::Len, 1),
            "bytes" => (Builtin::Bytes, 1),
            "slice" => (Builtin::Slice, 3),
            "u16le" => (Builtin::U16le, 2),
            "u16be" => (Builtin::U16be, 2),
            "u32le" => (Builtin::U32le, 2),
            "u32be" => (Builtin::U32be, 2),
            "crc32" => (Builtin::Crc32, 3),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Const(i64),
    Str(u32),
    Load(u32),
    Store(u32),
    StoreIndex(u32),
    Index,
    Arith(BinOp),
    Cmp(BinOp, u32),
    Neg,
    Not,
    BitNot,
    Bool,
    Jmp(u32),
    Jz(u32),
    Cov(u32, u32),
    Call(u32, u32),
    Builtin(Builtin),
    Ret,
    Assert,
    Pop,
}

#[derive(Debug, Clone)]
pub struct FuncInfo {
    pub name: String,
    pub entry: u32,
    pub nparams: u32,
    pub nlocals: u32,
}

/// A compiled target program. It is immutable and shared between workers.
#[derive(Debug, Clone)]
pub struct Program {
    pub code: Vec<Op>,
    pub lines: Vec<u32>,
    pub funcs: Vec<FuncInfo>,
    pub consts: Vec<Vec<u8>>,
    /// Map index and first source line of every instrumented block (line 0:
    /// a block with no line of its own).
    pub blocks: Vec<(u32, u32)>,
    /// Source line of every comparison site.
    pub cmp_lines: Vec<u32>,
    pub main: u32,
}

impl Program {
    pub fn compile(src: &str) -> Result<Program, CompileError> {
        let funcs = parse(src)?;
        let mut names = HashMap::new();
        for (i, f) in funcs.iter().enumerate() {
            if Builtin::lookup(&f.name).is_some() {
                return Err(CompileError {
                    line: f.line,
                    msg: format!("'{}' is a builtin", f.name),
                });
            }
            if names
                .insert(f.name.clone(), (i as u32, f.params.len()))
                .is_some()
            {
                return Err(CompileError {
                    line: f.line,
                    msg: format!("'{}' defined twice", f.name),
                });
            }
        }
        let main = match names.get("main") {
            Some(&(i, 1)) => i,
            _ => {
                return Err(CompileError {
                    line: 1,
                    msg: "need fn main(input)".into(),
                });
            }
        };
        let mut c = Compiler {
            prog: Program {
                code: Vec::new(),
                lines: Vec::new(),
                funcs: Vec::new(),
                consts: Vec::new(),
                blocks: Vec::new(),
                cmp_lines: Vec::new(),
                main,
            },
            names,
            locals: HashMap::new(),
            nlocals: 0,
            line: 0,
            breaks: Vec::new(),
            block_ids: HashSet::new(),
        };
        for f in &funcs {
            c.func(f)?;
        }
        Ok(c.prog)
    }

    pub fn num_lines(&self) -> u32 {
        self.lines.iter().copied().max().unwrap_or(0)
    }
}

struct Compiler {
    prog: Program,
    names: HashMap<String, (u32, usize)>,
    locals: HashMap<String, u32>,
    nlocals: u32,
    line: u32,
    breaks: Vec<Vec<usize>>,
    block_ids: HashSet<u32>,
}

type R = Result<(), CompileError>;

impl Compiler {
    fn emit(&mut self, op: Op) -> usize {
        self.prog.code.push(op);
        self.prog.lines.push(self.line);
        self.prog.code.len() - 1
    }
    fn here(&self) -> u32 {
        self.prog.code.len() as u32
    }
    fn patch(&mut self, at: usize, target: u32) {
        match &mut self.prog.code[at] {
            Op::Jmp(t) | Op::Jz(t) => *t = target,
            _ => unreachable!("patching a non-jump"),
        }
    }
    fn fail<T>(&self, msg: impl Into<String>) -> Result<T, CompileError> {
        Err(CompileError {
            line: self.line,
            msg: msg.into(),
        })
    }
    /// Starts a new instrumented basic block. `line` is where the block
    /// begins in the source, for coverage listings; 0 means it has no line of
    /// its own (a missing `else`, the exit of a loop).
    fn cov(&mut self, line: u32) {
        let block = self.prog.blocks.len() as u32;
        let mut id = (splitmix64(0x9e37_79b9_0000_0000 ^ block as u64) as usize % MAP_SIZE) as u32;
        // Two blocks with one id would be the same block to the coverage map.
        // While there are free ids, a taken one moves on to the next free id.
        if self.block_ids.len() < MAP_SIZE {
            while !self.block_ids.insert(id) {
                id = (id + 1) % MAP_SIZE as u32;
            }
        }
        self.prog.blocks.push((id, line));
        self.emit(Op::Cov(id, block));
    }

    fn func(&mut self, f: &Func) -> R {
        self.line = f.line;
        self.locals.clear();
        self.nlocals = 0;
        for p in &f.params {
            if self.locals.insert(p.clone(), self.nlocals).is_some() {
                return self.fail(format!("parameter '{p}' repeated"));
            }
            self.nlocals += 1;
        }
        let entry = self.here();
        let idx = self.prog.funcs.len();
        self.prog.funcs.push(FuncInfo {
            name: f.name.clone(),
            entry,
            nparams: f.params.len() as u32,
            nlocals: 0,
        });
        self.cov(f.line);
        self.block(&f.body)?;
        self.emit(Op::Const(0));
        self.emit(Op::Ret);
        self.prog.funcs[idx].nlocals = self.nlocals;
        Ok(())
    }

    fn block(&mut self, stmts: &[super::parser::Stmt]) -> R {
        for s in stmts {
            self.line = s.line;
            match &s.kind {
                StmtKind::Let(name, e) => {
                    self.expr(e)?;
                    let slot = match self.locals.get(name) {
                        Some(&s) => s,
                        None => {
                            self.locals.insert(name.clone(), self.nlocals);
                            self.nlocals += 1;
                            self.nlocals - 1
                        }
                    };
                    self.emit(Op::Store(slot));
                }
                StmtKind::Assign(name, e) => {
                    let slot = self.slot(name)?;
                    self.expr(e)?;
                    self.emit(Op::Store(slot));
                }
                StmtKind::AssignIndex(name, i, v) => {
                    let slot = self.slot(name)?;
                    self.expr(i)?;
                    self.expr(v)?;
                    self.emit(Op::StoreIndex(slot));
                }
                StmtKind::If(c, then, els) => {
                    self.expr(c)?;
                    let jz = self.emit(Op::Jz(0));
                    self.cov(then.first().map_or(s.line, |t| t.line));
                    self.block(then)?;
                    let jmp = self.emit(Op::Jmp(0));
                    let else_at = self.here();
                    self.patch(jz, else_at);
                    self.line = s.line;
                    self.cov(els.first().map_or(0, |e| e.line));
                    self.block(els)?;
                    let end = self.here();
                    self.patch(jmp, end);
                }
                StmtKind::While(c, body) => {
                    let top = self.here();
                    self.expr(c)?;
                    let jz = self.emit(Op::Jz(0));
                    self.cov(body.first().map_or(s.line, |b| b.line));
                    self.breaks.push(Vec::new());
                    self.block(body)?;
                    self.emit(Op::Jmp(top));
                    let exit = self.here();
                    self.patch(jz, exit);
                    for b in self.breaks.pop().unwrap_or_default() {
                        self.patch(b, exit);
                    }
                    self.line = s.line;
                    self.cov(0);
                }
                StmtKind::Return(e) => {
                    match e {
                        Some(e) => self.expr(e)?,
                        None => {
                            self.emit(Op::Const(0));
                        }
                    }
                    self.emit(Op::Ret);
                }
                StmtKind::Assert(e) => {
                    self.expr(e)?;
                    self.emit(Op::Assert);
                }
                StmtKind::Break => {
                    let at = self.emit(Op::Jmp(0));
                    match self.breaks.last_mut() {
                        Some(v) => v.push(at),
                        None => return self.fail("break outside a loop"),
                    }
                }
                StmtKind::Expr(e) => {
                    self.expr(e)?;
                    self.emit(Op::Pop);
                }
            }
        }
        Ok(())
    }

    fn slot(&self, name: &str) -> Result<u32, CompileError> {
        match self.locals.get(name) {
            Some(&s) => Ok(s),
            None => self.fail(format!("unknown variable '{name}'")),
        }
    }

    fn expr(&mut self, e: &Expr) -> R {
        match e {
            Expr::Int(v) => {
                self.emit(Op::Const(*v));
            }
            Expr::Str(s) => {
                let i = self.prog.consts.len() as u32;
                self.prog.consts.push(s.clone());
                self.emit(Op::Str(i));
            }
            Expr::Var(n) => {
                let s = self.slot(n)?;
                self.emit(Op::Load(s));
            }
            Expr::Index(a, i) => {
                self.expr(a)?;
                self.expr(i)?;
                self.emit(Op::Index);
            }
            Expr::Bin(op, l, r) => {
                self.expr(l)?;
                self.expr(r)?;
                if op.is_cmp() {
                    let site = self.prog.cmp_lines.len() as u32;
                    self.prog.cmp_lines.push(self.line);
                    self.emit(Op::Cmp(*op, site));
                } else {
                    self.emit(Op::Arith(*op));
                }
            }
            Expr::Neg(x) => {
                self.expr(x)?;
                self.emit(Op::Neg);
            }
            Expr::Not(x) => {
                self.expr(x)?;
                self.emit(Op::Not);
            }
            Expr::BitNot(x) => {
                self.expr(x)?;
                self.emit(Op::BitNot);
            }
            Expr::AndAnd(l, r) | Expr::OrOr(l, r) => {
                let is_and = matches!(e, Expr::AndAnd(..));
                self.expr(l)?;
                if !is_and {
                    self.emit(Op::Not);
                }
                let jz = self.emit(Op::Jz(0));
                self.cov(self.line);
                self.expr(r)?;
                self.emit(Op::Bool);
                let jmp = self.emit(Op::Jmp(0));
                let short = self.here();
                self.patch(jz, short);
                self.emit(Op::Const(if is_and { 0 } else { 1 }));
                let end = self.here();
                self.patch(jmp, end);
            }
            Expr::Call(name, args) => {
                if let Some((b, arity)) = Builtin::lookup(name) {
                    if args.len() != arity {
                        return self.fail(format!("{name} takes {arity} arguments"));
                    }
                    for a in args {
                        self.expr(a)?;
                    }
                    self.emit(Op::Builtin(b));
                } else if let Some(&(f, arity)) = self.names.get(name) {
                    if args.len() != arity {
                        return self.fail(format!("{name} takes {arity} arguments"));
                    }
                    for a in args {
                        self.expr(a)?;
                    }
                    self.emit(Op::Call(f, arity as u32));
                } else {
                    return self.fail(format!("unknown function '{name}'"));
                }
            }
        }
        Ok(())
    }
}
