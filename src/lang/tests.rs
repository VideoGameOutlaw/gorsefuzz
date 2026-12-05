//! VM semantics: each test checks a known result or a known crash.

use super::compiler::Program;
use super::vm::{CmpVal, CrashKind, Outcome, Trace, Vm};
use crate::coverage::{MAP_SIZE, classify};

fn run(src: &str, input: &[u8]) -> Outcome {
    let p = Program::compile(src).unwrap_or_else(|e| panic!("{e}"));
    let mut map = vec![0u8; MAP_SIZE];
    let mut tr = Trace {
        map: &mut map,
        cmplog: None,
        block_hits: None,
        forced: &[],
    };
    Vm::new(&p).run(input, &mut tr).0
}

fn val(src: &str, input: &[u8]) -> i64 {
    match run(src, input) {
        Outcome::Ok(v) => v,
        Outcome::Crash(c) => panic!("crashed: {:?} at line {}", c.kind, c.line),
    }
}

fn kind(src: &str, input: &[u8]) -> CrashKind {
    match run(src, input) {
        Outcome::Crash(c) => c.kind,
        Outcome::Ok(v) => panic!("returned {v}"),
    }
}

#[test]
fn arithmetic_and_precedence() {
    assert_eq!(val("fn main(i) { return 2 + 3 * 4 - 10 / 3; }", b""), 11);
    assert_eq!(val("fn main(i) { return -7 % 3; }", b""), -1);
    assert_eq!(val("fn main(i) { return (1 << 4) | 3 ^ 1; }", b""), 18);
    assert_eq!(val("fn main(i) { return ~0 & 0xff; }", b""), 255);
    assert_eq!(val("fn main(i) { return -8 >> 1; }", b""), -4);
}

#[test]
fn short_circuit_skips_the_right_side() {
    // The right side would index out of bounds if evaluated.
    assert_eq!(
        val("fn main(i) { return len(i) > 5 && i[5] == 1; }", b"ab"),
        0
    );
    assert_eq!(
        val("fn main(i) { return len(i) < 5 || i[5] == 1; }", b"ab"),
        1
    );
    assert_eq!(val("fn main(i) { return 0 || 7; }", b""), 1);
}

#[test]
fn loops_break_and_recursion() {
    let src = "fn fib(n) { if n < 2 { return n; } return fib(n - 1) + fib(n - 2); }
               fn main(i) { let s = 0; let k = 0; while 1 { if k == 10 { break; } s = s + k; k = k + 1; } return s * 1000 + fib(15); }";
    assert_eq!(val(src, b""), 45 * 1000 + 610);
}

#[test]
fn byte_arrays_are_values() {
    // Writing into a copy must not change the original.
    let src = "fn f(a) { a[0] = 9; return a[0]; } fn main(i) { let b = bytes(2); let r = f(b); return r * 10 + b[0]; }";
    assert_eq!(val(src, b""), 90);
    assert_eq!(
        val(
            "fn main(i) { let s = slice(i, 1, 2); return s == \"bc\"; }",
            b"abcd"
        ),
        1
    );
    assert_eq!(
        val(
            "fn main(i) { return u32le(i, 0) == 0x04030201 && u16be(i, 0) == 0x0102; }",
            &[1, 2, 3, 4]
        ),
        1
    );
}

#[test]
fn crc32_matches_reference() {
    assert_eq!(super::vm::crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        val("fn main(i) { return crc32(i, 0, len(i)); }", b"123456789"),
        0xCBF4_3926
    );
}

#[test]
fn every_fault_is_a_crash() {
    assert_eq!(
        kind("fn main(i) { assert(len(i) == 3); }", b"ab"),
        CrashKind::Assert
    );
    assert_eq!(
        kind("fn main(i) { return i[2]; }", b"ab"),
        CrashKind::OutOfBounds
    );
    assert_eq!(
        kind("fn main(i) { return i[-1]; }", b"ab"),
        CrashKind::OutOfBounds
    );
    assert_eq!(
        kind("fn main(i) { let b = bytes(4); b[4] = 1; }", b""),
        CrashKind::OutOfBounds
    );
    assert_eq!(
        kind("fn main(i) { return slice(i, 1, 5); }", b"abc"),
        CrashKind::OutOfBounds
    );
    assert_eq!(
        kind("fn main(i) { return 0x7fffffffffffffff + 1; }", b""),
        CrashKind::Overflow
    );
    assert_eq!(
        kind("fn main(i) { return 1 << 64; }", b""),
        CrashKind::Overflow
    );
    assert_eq!(
        kind("fn main(i) { return 0x4000000000000000 << 1; }", b""),
        CrashKind::Overflow
    );
    assert_eq!(
        kind("fn main(i) { return 5 / (len(i) - 2); }", b"ab"),
        CrashKind::DivZero
    );
    assert_eq!(kind("fn main(i) { while 1 { } }", b""), CrashKind::Timeout);
    assert_eq!(
        kind(
            "fn r(n) { return r(n + 1); } fn main(i) { return r(0); }",
            b""
        ),
        CrashKind::StackDepth
    );
    assert_eq!(
        kind("fn main(i) { return i + 1; }", b""),
        CrashKind::TypeError
    );
}

#[test]
fn crash_reports_line_and_stack() {
    let src = "fn inner(a) {\n  return a[10];\n}\nfn main(i) {\n  return inner(i);\n}";
    match run(src, b"x") {
        Outcome::Crash(c) => {
            assert_eq!(c.line, 2);
            assert_eq!(c.stack.len(), 2);
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn compile_errors_are_reported() {
    for bad in [
        "fn main(i) { return x; }",
        "fn main(i) { foo(); }",
        "fn main(i) { break; }",
        "fn f(a) { }",
        "fn main(i) { return len(i, 2); }",
    ] {
        assert!(Program::compile(bad).is_err(), "{bad}");
    }
}

#[test]
fn coverage_is_deterministic_and_input_sensitive() {
    let p = Program::compile(crate::targets::by_name("json").unwrap().source).unwrap();
    let cov = |input: &[u8]| {
        let mut map = vec![0u8; MAP_SIZE];
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: None,
            forced: &[],
        };
        Vm::new(&p).run(input, &mut tr);
        let mut f = Vec::new();
        classify(&mut map, &mut f);
        f
    };
    let a = cov(b"{\"k\": [1, true, null]}");
    assert_eq!(a, cov(b"{\"k\": [1, true, null]}"));
    assert_ne!(a, cov(b"[1, 2]"));
    // Loop iteration counts land in different buckets.
    assert_ne!(cov(b"[1]"), cov(b"[1,1,1,1,1]"));
}

#[test]
fn cmplog_records_both_operands() {
    let p = Program::compile(
        "fn main(i) { if u32le(i, 0) == 0xCAFE { return 1; } return slice(i, 0, 2) == \"ok\"; }",
    )
    .unwrap();
    let mut map = vec![0u8; MAP_SIZE];
    let mut log = Vec::new();
    let mut tr = Trace {
        map: &mut map,
        cmplog: Some(&mut log),
        block_hits: None,
        forced: &[],
    };
    Vm::new(&p).run(b"ABCD", &mut tr);
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].a, CmpVal::Int(0x4443_4241));
    assert_eq!(log[0].b, CmpVal::Int(0xCAFE));
    assert!(matches!(log[1].b, CmpVal::Bytes(b, 2) if &b[..2] == b"ok"));
}

#[test]
fn forced_sites_pass() {
    let p = Program::compile("fn main(i) { if len(i) == 99 { return 1; } return 0; }").unwrap();
    let mut map = vec![0u8; MAP_SIZE];
    let forced = [true];
    let mut tr = Trace {
        map: &mut map,
        cmplog: None,
        block_hits: None,
        forced: &forced,
    };
    assert_eq!(Vm::new(&p).run(b"", &mut tr).0, Outcome::Ok(1));
}

#[test]
fn all_targets_compile_and_accept_the_default_seed() {
    for t in &crate::targets::TARGETS {
        let p = Program::compile(t.source).unwrap_or_else(|e| panic!("{}: {e}", t.name));
        let mut map = vec![0u8; MAP_SIZE];
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: None,
            forced: &[],
        };
        let out = Vm::new(&p)
            .run(crate::fuzzer::DEFAULT_SEED_INPUT, &mut tr)
            .0;
        assert!(matches!(out, Outcome::Ok(_)), "{}: {out:?}", t.name);
    }
}

#[test]
fn blocks_are_attributed_to_the_line_they_start_on() {
    let src = "fn main(input) {\n    if input[0] == 'A' {\n        return 1;\n    }\n    let i = 0;\n    while i < 3 {\n        i = i + 1;\n    }\n    if i == 9 {\n        return 2;\n    } else {\n        return 3;\n    }\n}";
    let p = Program::compile(src).unwrap();
    let lines: Vec<u32> = p.blocks.iter().map(|b| b.1).collect();
    // entry, then, missing else, loop body, loop exit, then, else
    assert_eq!(lines, vec![1, 3, 0, 7, 0, 10, 12]);
}

#[test]
fn edge_counters_saturate_instead_of_wrapping_to_zero() {
    // The loop's back edge is taken n - 1 times. A wrapping 8-bit counter
    // reads 0 after 256 hits, which reports the edge as never taken.
    let p = Program::compile("fn main(i) { let k = 0; while k < len(i) { k = k + 1; } return k; }")
        .unwrap();
    let edges = |n: usize| {
        let mut map = vec![0u8; MAP_SIZE];
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: None,
            forced: &[],
        };
        assert_eq!(
            Vm::new(&p).run(&vec![0; n], &mut tr).0,
            Outcome::Ok(n as i64)
        );
        let max = map.iter().copied().max().unwrap_or(0);
        let mut f = Vec::new();
        classify(&mut map, &mut f);
        (f, max)
    };
    let (at_200, max_200) = edges(200);
    assert_eq!(max_200, 199);
    for n in [257, 513, 1025, 4096] {
        let (f, max) = edges(n);
        assert_eq!(max, 255, "{n} iterations");
        assert_eq!(f, at_200, "{n} iterations: same edges, same 128+ bucket");
    }
}

#[test]
fn every_block_gets_its_own_coverage_id() {
    // 3,001 blocks drawn at random from 16,384 ids would collide many times.
    let body = "if i[0] == 1 { x = x + 1; }\n".repeat(1500);
    let p = Program::compile(&format!("fn main(i) {{ let x = 0;\n{body} return x; }}")).unwrap();
    assert_eq!(p.blocks.len(), 3001);
    let ids: std::collections::HashSet<u32> = p.blocks.iter().map(|b| b.0).collect();
    assert_eq!(ids.len(), p.blocks.len());
    assert!(ids.iter().all(|&id| (id as usize) < MAP_SIZE));
    // More blocks than ids still compiles; ids are then shared.
    let body = "if i[0] == 1 { x = x + 1; }\n".repeat(9000);
    let p = Program::compile(&format!("fn main(i) {{ let x = 0;\n{body} return x; }}")).unwrap();
    assert_eq!(p.blocks.len(), 18001);
    assert!(p.blocks.iter().all(|b| (b.0 as usize) < MAP_SIZE));
}

#[test]
fn long_array_operations_are_charged_to_the_step_budget() {
    // Each iteration compares two 64 KiB arrays, or copies one on write.
    // Charged at one step per 64 bytes, the budget of 200,000 steps allows
    // fewer than 200 iterations; uncharged, it would allow tens of thousands.
    for body in ["if a == b { n = n + 1; }", "b = a; a[0] = n;"] {
        let src = format!(
            "fn main(i) {{ let a = bytes(65536); let b = bytes(65536); let n = 0;\n while 1 {{\n {body}\n }} return n; }}"
        );
        let p = Program::compile(&src).unwrap();
        let mut map = vec![0u8; MAP_SIZE];
        let mut hits = vec![0u32; p.blocks.len()];
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: Some(&mut hits),
            forced: &[],
        };
        let (out, _) = Vm::new(&p).run(b"", &mut tr);
        assert!(matches!(out, Outcome::Crash(c) if c.kind == CrashKind::Timeout));
        // Block 1 is the loop body.
        assert_eq!(p.blocks[1].1, 3);
        assert!(
            (100..200).contains(&hits[1]),
            "{body}: {} iterations",
            hits[1]
        );
    }
}
