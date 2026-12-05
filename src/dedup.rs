//! Crash deduplication by stack hash.
//!
//! The id of a crash is its kind, the faulting instruction and the call sites
//! of the innermost frames, after recursion has been folded out of the stack.
//! Frame bases are left out: they depend on how deep the call chain is, the
//! way stack addresses do, so including them would split one bug into many
//! ids. All timeouts share one id, because the instruction at which the step
//! budget runs out says nothing about the cause.

use crate::lang::vm::{Crash, CrashKind, Frame};

pub const TOP_FRAMES: usize = 3;

fn mix(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(0x0100_0000_01b3).rotate_left(29)
}

/// Removes recursion from a call stack (outermost frame first): whenever a
/// function is entered that is already on the folded stack, everything above
/// its first activation is dropped. What is left is a path through the call
/// graph that visits each function once, and every remaining call site is a
/// real call from the function below it. Without this a recursive parser
/// gives one bug a different stack for every nesting of its input.
pub fn fold_recursion(stack: &[Frame]) -> Vec<Frame> {
    let mut out: Vec<Frame> = Vec::new();
    for f in stack {
        match out.iter().position(|g| g.func == f.func) {
            Some(i) => out.truncate(i + 1),
            None => out.push(*f),
        }
    }
    out
}

pub fn crash_id(c: &Crash) -> u64 {
    let mut h = mix(0xcbf2_9ce4_8422_2325, c.kind as u64);
    if c.kind == CrashKind::Timeout {
        // Where the step budget happens to run out is arbitrary.
        return h;
    }
    h = mix(h, c.pc as u64);
    let folded = fold_recursion(&c.stack);
    for f in folded.iter().rev().take(TOP_FRAMES) {
        h = mix(h, f.func as u64);
        h = mix(h, f.call_pc as u64);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::MAP_SIZE;
    use crate::lang::compiler::Program;
    use crate::lang::vm::{Outcome, Trace, Vm};

    fn crash_of(p: &Program, input: &[u8]) -> Crash {
        let mut map = vec![0u8; MAP_SIZE];
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: None,
            forced: &[],
        };
        match Vm::new(p).run(input, &mut tr).0 {
            Outcome::Crash(c) => c,
            o => panic!("no crash: {o:?}"),
        }
    }

    #[test]
    fn same_bug_at_different_depths_has_one_id() {
        let src = "fn walk(a, i, pad) { let x = pad; if i == len(a) - 1 { assert(a[i] != 'X'); return 0; } return walk(a, i + 1, x); }
                   fn main(input) { return walk(input, 0, 0); }";
        let p = Program::compile(src).unwrap();
        let shallow = crash_of(&p, b"AAAX");
        let deep = crash_of(&p, b"AAAAAAAAAX");
        assert_ne!(shallow.stack.len(), deep.stack.len());
        assert_eq!(crash_id(&shallow), crash_id(&deep));
    }

    #[test]
    fn every_timeout_has_the_same_id() {
        let src = "fn main(input) {\n let i = 0;\n if input[0] == 'A' {\n while 1 { i = i + 1; }\n }\n while 1 { i = i + 2; }\n return i; }";
        let p = Program::compile(src).unwrap();
        let (a, b) = (crash_of(&p, b"A"), crash_of(&p, b"B"));
        assert_eq!((a.kind, b.kind), (CrashKind::Timeout, CrashKind::Timeout));
        assert_ne!(a.line, b.line);
        assert_eq!(crash_id(&a), crash_id(&b));
    }

    #[test]
    fn different_bugs_have_different_ids() {
        let src = "fn main(input) { if input[0] == 'A' { assert(0); } let q = 10 / (input[0] - 'B'); return input[9]; }";
        let p = Program::compile(src).unwrap();
        let a = crash_of(&p, b"A");
        let b = crash_of(&p, b"B");
        let c = crash_of(&p, b"C");
        assert_ne!(crash_id(&a), crash_id(&b));
        assert_ne!(crash_id(&b), crash_id(&c));
    }

    #[test]
    fn recursion_is_folded_out_of_the_stack() {
        let fr = |func, call_pc| Frame {
            func,
            call_pc,
            base: 0,
        };
        // main -> a -> b -> a -> b -> c: mutual recursion collapses to a, b, c,
        // and b keeps the call site of the activation that led to c.
        let stack = [
            fr(0, u32::MAX),
            fr(1, 10),
            fr(2, 20),
            fr(1, 30),
            fr(2, 21),
            fr(3, 40),
        ];
        let folded = fold_recursion(&stack);
        assert_eq!(
            folded,
            vec![fr(0, u32::MAX), fr(1, 10), fr(2, 21), fr(3, 40)]
        );
        // A stack without recursion is left alone.
        assert_eq!(fold_recursion(&folded), folded);
    }

    #[test]
    fn one_bug_reached_through_different_recursive_chains_has_one_id() {
        // The fault in `leaf` is reached through `node` calling itself from
        // two different call sites, in every order and to any depth.
        let src = "fn leaf(a, i) { assert(a[i] != 'X'); return i + 1; }
                   fn node(a, i) {
                       if a[i] == '(' { return node(a, i + 1); }
                       if a[i] == '[' { return node(a, i + 1); }
                       return leaf(a, i);
                   }
                   fn main(input) { return node(input, 0); }";
        let p = Program::compile(src).unwrap();
        let ids: Vec<u64> = [&b"X"[..], b"(X", b"[X", b"([X", b"[(X", b"(([[(X"]
            .iter()
            .map(|i| crash_id(&crash_of(&p, i)))
            .collect();
        assert!(ids.iter().all(|&i| i == ids[0]), "{ids:x?}");
        // A different fault in the same function keeps its own id.
        assert_ne!(crash_id(&crash_of(&p, b"((")), ids[0]);
    }
}
