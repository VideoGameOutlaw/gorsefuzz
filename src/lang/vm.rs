//! The bytecode interpreter. It records AFL-style edge coverage, comparison
//! operands for CmpLog, and turns every runtime fault into a [`Crash`].

use super::compiler::{Builtin, Op, Program};
use super::parser::BinOp;
use crate::coverage::MAP_MASK;
use std::rc::Rc;

#[derive(Debug, Clone)]
pub enum Value {
    Int(i64),
    Bytes(Rc<Vec<u8>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrashKind {
    Assert,
    OutOfBounds,
    Overflow,
    DivZero,
    Timeout,
    StackDepth,
    TypeError,
}

impl CrashKind {
    pub fn name(self) -> &'static str {
        match self {
            CrashKind::Assert => "assertion failed",
            CrashKind::OutOfBounds => "index out of bounds",
            CrashKind::Overflow => "integer overflow",
            CrashKind::DivZero => "division by zero",
            CrashKind::Timeout => "timeout",
            CrashKind::StackDepth => "stack depth exceeded",
            CrashKind::TypeError => "type error",
        }
    }
}

/// One call frame at the moment of a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub func: u32,
    /// Program counter of the call instruction (the "return address").
    pub call_pc: u32,
    /// Where this frame's locals start. It depends on the depth of the call
    /// chain, like a stack address does, so it must not be part of a crash id.
    pub base: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crash {
    pub kind: CrashKind,
    pub pc: u32,
    pub line: u32,
    /// Innermost frame last.
    pub stack: Vec<Frame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(i64),
    Crash(Crash),
}

/// An operand recorded by CmpLog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpVal {
    Int(i64),
    Bytes([u8; 32], u8),
}

impl CmpVal {
    fn of(v: &Value) -> CmpVal {
        match v {
            Value::Int(i) => CmpVal::Int(*i),
            Value::Bytes(b) => {
                let n = b.len().min(32);
                let mut buf = [0u8; 32];
                buf[..n].copy_from_slice(&b[..n]);
                CmpVal::Bytes(buf, n as u8)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmpEntry {
    pub site: u32,
    pub op: BinOp,
    pub a: CmpVal,
    pub b: CmpVal,
}

pub const CMPLOG_CAP: usize = 4096;

/// What the interpreter records while it runs.
pub struct Trace<'a> {
    pub map: &'a mut [u8],
    pub cmplog: Option<&'a mut Vec<CmpEntry>>,
    pub block_hits: Option<&'a mut [u32]>,
    /// Comparison sites forced to succeed (checksum bypass). Empty means none.
    pub forced: &'a [bool],
}

pub struct Vm<'p> {
    prog: &'p Program,
    consts: Vec<Rc<Vec<u8>>>,
    stack: Vec<Value>,
    locals: Vec<Value>,
    frames: Vec<(u32, u32, u32, u32)>,
    pub budget: u64,
    pub max_depth: usize,
}

pub const DEFAULT_BUDGET: u64 = 200_000;
pub const DEFAULT_DEPTH: usize = 64;

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

impl<'p> Vm<'p> {
    pub fn new(prog: &'p Program) -> Vm<'p> {
        Vm {
            prog,
            consts: prog.consts.iter().map(|c| Rc::new(c.clone())).collect(),
            stack: Vec::with_capacity(64),
            locals: Vec::with_capacity(64),
            frames: Vec::with_capacity(16),
            budget: DEFAULT_BUDGET,
            max_depth: DEFAULT_DEPTH,
        }
    }

    pub fn program(&self) -> &'p Program {
        self.prog
    }

    /// Runs `main(input)` and returns the outcome and the number of steps.
    pub fn run(&mut self, input: &[u8], tr: &mut Trace<'_>) -> (Outcome, u64) {
        let prog = self.prog;
        let code = &prog.code[..];
        self.stack.clear();
        self.locals.clear();
        self.frames.clear();
        let main = &prog.funcs[prog.main as usize];
        self.locals.push(Value::Bytes(Rc::new(input.to_vec())));
        self.locals.resize(main.nlocals as usize, Value::Int(0));
        // (func, call pc, locals base, return pc)
        self.frames.push((prog.main, u32::MAX, 0, u32::MAX));
        let mut pc = main.entry as usize;
        let mut base = 0usize;
        let mut prev: u32 = 0;
        let mut steps: u64 = 0;
        macro_rules! crash {
            ($k:expr) => {
                return (Outcome::Crash(self.crash($k, pc as u32)), steps)
            };
        }
        macro_rules! pop_int {
            () => {
                match self.stack.pop() {
                    Some(Value::Int(v)) => v,
                    _ => crash!(CrashKind::TypeError),
                }
            };
        }
        macro_rules! pop_bytes {
            () => {
                match self.stack.pop() {
                    Some(Value::Bytes(b)) => b,
                    _ => crash!(CrashKind::TypeError),
                }
            };
        }
        loop {
            steps += 1;
            if steps > self.budget {
                crash!(CrashKind::Timeout);
            }
            let op = code[pc];
            match op {
                Op::Const(v) => self.stack.push(Value::Int(v)),
                Op::Str(i) => self
                    .stack
                    .push(Value::Bytes(self.consts[i as usize].clone())),
                Op::Load(s) => {
                    let v = self.locals[base + s as usize].clone();
                    self.stack.push(v);
                }
                Op::Store(s) => {
                    let v = self.stack.pop().unwrap_or(Value::Int(0));
                    self.locals[base + s as usize] = v;
                }
                Op::StoreIndex(s) => {
                    let v = pop_int!();
                    let i = pop_int!();
                    let slot = base + s as usize;
                    let n = match &self.locals[slot] {
                        Value::Bytes(a) => a.len(),
                        Value::Int(_) => crash!(CrashKind::TypeError),
                    };
                    if i < 0 || i >= n as i64 {
                        crash!(CrashKind::OutOfBounds);
                    }
                    if let Value::Bytes(arr) = &mut self.locals[slot] {
                        if Rc::strong_count(arr) > 1 {
                            // Copy on write: the copy is paid for in steps.
                            steps += n as u64 / 64;
                        }
                        Rc::make_mut(arr)[i as usize] = v as u8;
                    }
                }
                Op::Index => {
                    let i = pop_int!();
                    let arr = pop_bytes!();
                    if i < 0 || i >= arr.len() as i64 {
                        crash!(CrashKind::OutOfBounds);
                    }
                    self.stack.push(Value::Int(arr[i as usize] as i64));
                }
                Op::Arith(bop) => {
                    let b = pop_int!();
                    let a = pop_int!();
                    let r = match bop {
                        BinOp::Add => a.checked_add(b),
                        BinOp::Sub => a.checked_sub(b),
                        BinOp::Mul => a.checked_mul(b),
                        BinOp::Div | BinOp::Rem => {
                            if b == 0 {
                                crash!(CrashKind::DivZero);
                            }
                            if bop == BinOp::Div {
                                a.checked_div(b)
                            } else {
                                a.checked_rem(b)
                            }
                        }
                        BinOp::And => Some(a & b),
                        BinOp::Or => Some(a | b),
                        BinOp::Xor => Some(a ^ b),
                        BinOp::Shl => {
                            if (0..64).contains(&b) && (a << b) >> b == a {
                                Some(a << b)
                            } else {
                                None
                            }
                        }
                        BinOp::Shr => {
                            if (0..64).contains(&b) {
                                Some(a >> b)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    match r {
                        Some(v) => self.stack.push(Value::Int(v)),
                        None => crash!(CrashKind::Overflow),
                    }
                }
                Op::Cmp(bop, site) => {
                    let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) else {
                        crash!(CrashKind::TypeError)
                    };
                    if let Some(log) = tr.cmplog.as_deref_mut()
                        && log.len() < CMPLOG_CAP
                    {
                        log.push(CmpEntry {
                            site,
                            op: bop,
                            a: CmpVal::of(&a),
                            b: CmpVal::of(&b),
                        });
                    }
                    let mut r = match (&a, &b) {
                        (Value::Int(x), Value::Int(y)) => match bop {
                            BinOp::Eq => x == y,
                            BinOp::Ne => x != y,
                            BinOp::Lt => x < y,
                            BinOp::Le => x <= y,
                            BinOp::Gt => x > y,
                            _ => x >= y,
                        },
                        (Value::Bytes(x), Value::Bytes(y)) => {
                            // Comparing long arrays is not free.
                            steps += x.len().min(y.len()) as u64 / 64;
                            match bop {
                                BinOp::Eq => x == y,
                                BinOp::Ne => x != y,
                                _ => crash!(CrashKind::TypeError),
                            }
                        }
                        _ => crash!(CrashKind::TypeError),
                    };
                    if tr.forced.get(site as usize) == Some(&true) {
                        r = bop != BinOp::Ne;
                    }
                    self.stack.push(Value::Int(r as i64));
                }
                Op::Neg => {
                    let a = pop_int!();
                    match a.checked_neg() {
                        Some(v) => self.stack.push(Value::Int(v)),
                        None => crash!(CrashKind::Overflow),
                    }
                }
                Op::Not => {
                    let a = pop_int!();
                    self.stack.push(Value::Int((a == 0) as i64));
                }
                Op::BitNot => {
                    let a = pop_int!();
                    self.stack.push(Value::Int(!a));
                }
                Op::Bool => {
                    let a = pop_int!();
                    self.stack.push(Value::Int((a != 0) as i64));
                }
                Op::Jmp(t) => {
                    pc = t as usize;
                    continue;
                }
                Op::Jz(t) => {
                    if pop_int!() == 0 {
                        pc = t as usize;
                        continue;
                    }
                }
                Op::Cov(id, block) => {
                    let e = ((id ^ prev) & MAP_MASK) as usize;
                    // Saturating: a wrapping counter would report an edge
                    // taken 256 times as never taken.
                    tr.map[e] = tr.map[e].saturating_add(1);
                    prev = id >> 1;
                    if let Some(h) = tr.block_hits.as_deref_mut() {
                        h[block as usize] += 1;
                    }
                }
                Op::Call(f, argc) => {
                    if self.frames.len() >= self.max_depth {
                        crash!(CrashKind::StackDepth);
                    }
                    let info = &prog.funcs[f as usize];
                    let new_base = self.locals.len();
                    let args_from = self.stack.len() - argc as usize;
                    self.locals.extend(self.stack.drain(args_from..));
                    self.locals
                        .resize(new_base + info.nlocals as usize, Value::Int(0));
                    self.frames
                        .push((f, pc as u32, new_base as u32, pc as u32 + 1));
                    base = new_base;
                    pc = info.entry as usize;
                    continue;
                }
                Op::Ret => {
                    let v = self.stack.pop().unwrap_or(Value::Int(0));
                    let (_, _, fbase, ret) = self.frames.pop().unwrap_or((0, 0, 0, u32::MAX));
                    if ret == u32::MAX {
                        return match v {
                            Value::Int(i) => (Outcome::Ok(i), steps),
                            Value::Bytes(b) => (Outcome::Ok(b.len() as i64), steps),
                        };
                    }
                    self.locals.truncate(fbase as usize);
                    base = self.frames.last().map(|f| f.2 as usize).unwrap_or(0);
                    self.stack.push(v);
                    pc = ret as usize;
                    continue;
                }
                Op::Assert => {
                    if pop_int!() == 0 {
                        crash!(CrashKind::Assert);
                    }
                }
                Op::Pop => {
                    self.stack.pop();
                }
                Op::Builtin(bi) => match bi {
                    Builtin::Len => {
                        let a = pop_bytes!();
                        self.stack.push(Value::Int(a.len() as i64));
                    }
                    Builtin::Bytes => {
                        let n = pop_int!();
                        if !(0..=65536).contains(&n) {
                            crash!(CrashKind::OutOfBounds);
                        }
                        steps += n as u64 / 64;
                        self.stack.push(Value::Bytes(Rc::new(vec![0; n as usize])));
                    }
                    Builtin::Slice | Builtin::Crc32 => {
                        let n = pop_int!();
                        let off = pop_int!();
                        let a = pop_bytes!();
                        let Some(end) = off.checked_add(n) else {
                            crash!(CrashKind::Overflow)
                        };
                        if off < 0 || n < 0 || end > a.len() as i64 {
                            crash!(CrashKind::OutOfBounds);
                        }
                        let s = &a[off as usize..end as usize];
                        steps += n as u64 / 8;
                        if bi == Builtin::Slice {
                            self.stack.push(Value::Bytes(Rc::new(s.to_vec())));
                        } else {
                            self.stack.push(Value::Int(crc32(s) as i64));
                        }
                    }
                    Builtin::U16le | Builtin::U16be | Builtin::U32le | Builtin::U32be => {
                        let off = pop_int!();
                        let a = pop_bytes!();
                        let w = if matches!(bi, Builtin::U16le | Builtin::U16be) {
                            2
                        } else {
                            4
                        };
                        if off < 0 || off > a.len() as i64 - w as i64 {
                            crash!(CrashKind::OutOfBounds);
                        }
                        let s = &a[off as usize..off as usize + w];
                        let mut v: u64 = 0;
                        for k in 0..w {
                            let byte = if matches!(bi, Builtin::U16le | Builtin::U32le) {
                                s[w - 1 - k]
                            } else {
                                s[k]
                            };
                            v = (v << 8) | byte as u64;
                        }
                        self.stack.push(Value::Int(v as i64));
                    }
                },
            }
            pc += 1;
        }
    }

    fn crash(&self, kind: CrashKind, pc: u32) -> Crash {
        Crash {
            kind,
            pc,
            line: self.prog.lines.get(pc as usize).copied().unwrap_or(0),
            stack: self
                .frames
                .iter()
                .map(|&(func, call_pc, base, _)| Frame {
                    func,
                    call_pc,
                    base,
                })
                .collect(),
        }
    }
}
