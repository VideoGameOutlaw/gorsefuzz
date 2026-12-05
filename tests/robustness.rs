//! Property tests: the compiler and the VM are themselves fuzzed. No source
//! text may panic the compiler, and no program on any input may panic the VM,
//! run past its step budget, or behave differently when it is run again or
//! traced. Everything is driven by the crate's own seeded generator, so the
//! same programs and inputs are tried on every platform.

use gorsefuzz::coverage::MAP_SIZE;
use gorsefuzz::dedup::crash_id;
use gorsefuzz::lang::parser::MAX_NESTING;
use gorsefuzz::lang::vm::{CMPLOG_CAP, CmpEntry, CrashKind, Outcome, Trace, Vm};
use gorsefuzz::mutate::mutate_once;
use gorsefuzz::rng::Rng;
use gorsefuzz::{Config, Fuzzer, Program, Schedule, targets};

const BUDGET: u64 = 20_000;
/// The most one instruction can add to the step count (a 65536-byte slice).
const STEP_SLACK: u64 = 65536 / 8 + 1;

fn pick<'a>(rng: &mut Rng, items: &[&'a str]) -> &'a str {
    items[rng.below(items.len())]
}

fn random_input(rng: &mut Rng) -> Vec<u8> {
    let n = match rng.below(4) {
        0 => 0,
        1 => rng.below(4),
        2 => rng.below(40),
        _ => rng.below(600),
    };
    let ascii = rng.below(2) == 0;
    (0..n)
        .map(|_| {
            let b = rng.next_u64() as u8;
            if ascii { b % 96 + 32 } else { b }
        })
        .collect()
}

/// Runs one input three ways and checks everything that must hold for any
/// program. Returns the outcome.
fn check_run(p: &Program, input: &[u8]) -> Outcome {
    let mut vm = Vm::new(p);
    vm.budget = BUDGET;
    let mut exec = |cmplog: Option<&mut Vec<CmpEntry>>, hits: Option<&mut [u32]>| {
        let mut map = vec![0u8; MAP_SIZE];
        let mut tr = Trace {
            map: &mut map,
            cmplog,
            block_hits: hits,
            forced: &[],
        };
        let (outcome, steps) = vm.run(input, &mut tr);
        (outcome, steps, map)
    };
    let plain = exec(None, None);
    let again = exec(None, None);
    assert_eq!(plain, again, "a second run differed");
    let mut log = Vec::new();
    let mut hits = vec![0u32; p.blocks.len()];
    let traced = exec(Some(&mut log), Some(&mut hits));
    assert_eq!(plain, traced, "tracing changed the run");
    let (outcome, steps, map) = plain;
    assert!(log.len() <= CMPLOG_CAP);
    assert!(log.iter().all(|e| (e.site as usize) < p.cmp_lines.len()));
    assert!(steps <= BUDGET + STEP_SLACK, "{steps} steps");
    // Every executed block is counted once in the map (counters saturate at
    // 255) and once in the per-block hits.
    let executed: u64 = hits.iter().map(|&h| h as u64).sum();
    let counted: u64 = map.iter().map(|&c| c as u64).sum();
    assert!(hits[0] > 0 || p.main != 0, "main's entry block always runs");
    assert!(counted <= executed);
    if map.iter().all(|&c| c < 255) {
        assert_eq!(counted, executed);
    }
    if let Outcome::Crash(c) = &outcome {
        assert_eq!(c.stack[0].func, p.main);
        assert!(c.stack.len() <= vm.max_depth);
        assert!((c.pc as usize) < p.code.len());
        assert!(c.line >= 1 && c.line <= p.num_lines());
        match c.kind {
            CrashKind::Timeout => assert!(steps > BUDGET),
            CrashKind::StackDepth => assert_eq!(c.stack.len(), vm.max_depth),
            _ => assert!(steps <= BUDGET),
        }
    }
    outcome
}

struct Gen {
    rng: Rng,
    out: String,
}

const INTS: [&str; 4] = ["x", "y", "z", "n"];
const ARRAYS: [&str; 3] = ["input", "a", "b"];
const BINOPS: [&str; 18] = [
    "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">", ">=", "&&",
    "||",
];

impl Gen {
    fn expr(&mut self, depth: usize) {
        // Arrays show up where integers are expected now and then: a type
        // error must be a crash of the target, never of the host.
        let choice = match self.rng.below(if depth == 0 { 20 } else { 60 }) {
            0 => 2,
            c @ 1..20 => c % 2,
            c => 3 + c % 9,
        };
        match choice {
            0 => {
                let v = match self.rng.below(5) {
                    0 => 0,
                    1 => self.rng.below(4) as i64,
                    2 => self.rng.below(300) as i64,
                    3 => 0x7fff_ffff_ffff_ffff,
                    _ => (self.rng.next_u64() >> 20) as i64,
                };
                self.out.push_str(&v.to_string());
            }
            1 => {
                let v = pick(&mut self.rng, &INTS);
                self.out.push_str(v);
            }
            2 => {
                let v = pick(&mut self.rng, &ARRAYS);
                self.out.push_str(v);
            }
            3..=5 => {
                let op = pick(&mut self.rng, &BINOPS);
                self.out.push('(');
                self.expr(depth - 1);
                self.out.push_str(&format!(" {op} "));
                self.expr(depth - 1);
                self.out.push(')');
            }
            6 => {
                let op = pick(&mut self.rng, &["-", "!", "~"]);
                self.out.push_str(op);
                self.expr(depth - 1);
            }
            7 | 8 => {
                let v = pick(&mut self.rng, &ARRAYS);
                self.out.push_str(v);
                self.out.push('[');
                self.expr(depth - 1);
                self.out.push(']');
            }
            9 => {
                let (name, arity) = [
                    ("len", 1),
                    ("bytes", 1),
                    ("slice", 3),
                    ("crc32", 3),
                    ("u16le", 2),
                    ("u16be", 2),
                    ("u32le", 2),
                    ("u32be", 2),
                ][self.rng.below(8)];
                self.call(name, arity, depth);
            }
            10 => {
                let f = pick(&mut self.rng, &["f", "g"]);
                self.call(f, 2, depth);
            }
            _ => self.out.push_str("\"ab\\x00\""),
        }
    }

    /// A branch condition. Half of them test the input the way a parser
    /// does (a byte, a magic number, a checksum), so that the fuzzer has
    /// coverage to follow, comparisons to solve and checksums to bypass.
    fn cond(&mut self) {
        let k = self.rng.below(12);
        let byte = 32 + self.rng.below(90);
        let magic = 0x0100_0000 + (self.rng.next_u64() >> 36);
        match self.rng.below(16) {
            0..6 => self
                .out
                .push_str(&format!("(len(input) > {k} && input[{k}] == {byte})")),
            6..9 => self.out.push_str(&format!(
                "(len(input) >= {} && u32le(input, {k}) == {magic})",
                k + 4
            )),
            9..11 => self.out.push_str(&format!(
                "(len(input) >= {} && crc32(input, 0, {k}) == u32be(input, {k}))",
                k + 4
            )),
            11..15 => self
                .out
                .push_str(&format!("(len(input) % {} < {k})", k + 2)),
            _ => self.expr(3),
        }
    }

    fn call(&mut self, name: &str, arity: usize, depth: usize) {
        self.out.push_str(name);
        self.out.push('(');
        for k in 0..arity {
            if k > 0 {
                self.out.push_str(", ");
            }
            self.expr(depth - 1);
        }
        self.out.push(')');
    }

    fn block(&mut self, depth: usize, in_loop: bool) {
        self.out.push_str("{\n");
        self.stmts(depth, in_loop);
        self.out.push('}');
    }

    fn stmts(&mut self, depth: usize, in_loop: bool) {
        let n = 1 + self.rng.below(4);
        for _ in 0..n {
            let choice = self.rng.below(if depth == 0 { 6 } else { 9 });
            match choice {
                0 | 1 => {
                    let kw = if self.rng.below(3) == 0 { "let " } else { "" };
                    let v = if self.rng.below(4) == 0 {
                        pick(&mut self.rng, &["a", "b"])
                    } else {
                        pick(&mut self.rng, &INTS)
                    };
                    self.out.push_str(&format!("{kw}{v} = "));
                    self.expr(3);
                    self.out.push_str(";\n");
                }
                2 => {
                    let v = pick(&mut self.rng, &["a", "b", "x"]);
                    self.out.push_str(&format!("{v}["));
                    self.expr(2);
                    self.out.push_str("] = ");
                    self.expr(2);
                    self.out.push_str(";\n");
                }
                3 => {
                    self.out.push_str("assert(");
                    self.expr(3);
                    self.out.push_str(");\n");
                }
                4 => {
                    self.out.push_str("return ");
                    self.expr(3);
                    self.out.push_str(";\n");
                }
                5 => {
                    if in_loop {
                        self.out.push_str("break;\n");
                    } else {
                        self.expr(3);
                        self.out.push_str(";\n");
                    }
                }
                6 | 7 => {
                    self.out.push_str("if ");
                    self.cond();
                    self.out.push(' ');
                    self.block(depth - 1, in_loop);
                    if self.rng.below(2) == 0 {
                        self.out.push_str(" else ");
                        self.block(depth - 1, in_loop);
                    }
                    self.out.push('\n');
                }
                _ => {
                    self.out.push_str("while ");
                    self.cond();
                    self.out.push(' ');
                    self.block(depth - 1, true);
                    self.out.push('\n');
                }
            }
        }
    }

    fn func(&mut self, name: &str, params: &str) {
        self.out.push_str(&format!("fn {name}({params}) {{\n"));
        self.out.push_str(
            "let x = 0; let y = 1; let z = 2; let n = 3; let a = bytes(8); let b = \"hello\";\n",
        );
        if name != "main" {
            self.out.push_str("let input = p;\n");
        }
        if name == "main" {
            // A row of independent input-dependent sections, so that most
            // inputs get past the first statement.
            for _ in 0..6 {
                self.out.push_str("if ");
                self.cond();
                self.out.push(' ');
                self.block(2, false);
                self.out.push('\n');
            }
        } else {
            self.stmts(3, false);
        }
        self.out.push_str("return x;\n}\n");
    }

    fn program(seed: u64) -> String {
        let mut g = Gen {
            rng: Rng::new(seed),
            out: String::new(),
        };
        g.func("f", "p, q");
        g.func("g", "p, q");
        g.func("main", "input");
        g.out
    }
}

#[test]
fn generated_programs_never_panic_the_vm() {
    let mut rng = Rng::new(0xF00D);
    let mut kinds = std::collections::HashSet::new();
    let mut returned = 0;
    for seed in 0..400 {
        let src = Gen::program(seed);
        let p = Program::compile(&src).unwrap_or_else(|e| panic!("{e}\n{src}"));
        for _ in 0..12 {
            let input = random_input(&mut rng);
            match check_run(&p, &input) {
                Outcome::Crash(c) => {
                    kinds.insert(c.kind);
                }
                Outcome::Ok(_) => returned += 1,
            }
        }
    }
    // The generator really reaches every way a program can end.
    assert_eq!(kinds.len(), 7, "{kinds:?}");
    assert!(returned > 100, "{returned} runs returned");
}

#[test]
fn the_fuzzer_survives_generated_programs_and_reports_only_real_crashes() {
    let (mut checked, mut kept) = (0, 0);
    for seed in 0..80u64 {
        let src = Gen::program(1000 + seed);
        let p = Program::compile(&src).unwrap();
        let cfg = Config {
            schedule: [Schedule::Fast, Schedule::Explore, Schedule::Entropic][seed as usize % 3],
            cmplog: true,
            dict: true,
            bypass: seed % 2 == 0,
            feedback: seed % 5 != 0,
            seed,
        };
        let mut f = Fuzzer::new(&p, cfg);
        f.add_seed(b"");
        f.add_seed(b"NC\x03 some seed with \x00 bytes \xff\xfe 0123456789");
        f.fuzz_until(3000);
        assert!(f.execs >= 3000);
        kept += f.corpus.len();
        let crashes = f.crashes.clone();
        let mut ids = std::collections::HashSet::new();
        for c in &crashes {
            assert!(ids.insert(c.id), "one id reported twice");
            // Reported inputs crash a fresh VM with nothing forced, under the
            // id they were filed under, also when found with bypass on.
            let fresh = match Fuzzer::new(&p, Config::default()).probe(&c.input).0 {
                Outcome::Crash(x) => x,
                Outcome::Ok(v) => panic!("reported input returned {v}\n{src}"),
            };
            assert_eq!(crash_id(&fresh), c.id);
            if c.crash.kind == CrashKind::Timeout {
                continue;
            }
            let min = f.minimize_crash(&c.input);
            assert!(min.len() <= c.input.len());
            match Fuzzer::new(&p, Config::default()).probe(&min).0 {
                Outcome::Crash(x) => assert_eq!(crash_id(&x), c.id, "tmin changed the crash"),
                Outcome::Ok(_) => panic!("the minimized input does not crash\n{src}"),
            }
            checked += 1;
        }
    }
    println!("{checked} crashes checked, {kept} corpus entries");
    assert!(
        checked > 100 && kept > 200,
        "{checked} crashes, {kept} entries"
    );
}

const SOUP: [&str; 44] = [
    "fn", "let", "if", "else", "while", "return", "assert", "break", "main", "input", "x", "len",
    "bytes", "slice", "u32le", "(", ")", "{", "}", "[", "]", ",", ";", "=", "==", "!=", "<", ">=",
    "&&", "||", "+", "-", "*", "/", "%", "<<", "!", "~", "0", "1", "0xff", "'A'", "\"s\"", "\n",
];

#[test]
fn no_source_text_panics_the_compiler() {
    let mut rng = Rng::new(0xBEEF);
    let (mut ok, mut bad) = (0, 0);
    let mut try_source = |src: &str, rng: &mut Rng| match Program::compile(src) {
        Ok(p) => {
            ok += 1;
            for _ in 0..3 {
                let input = random_input(rng);
                check_run(&p, &input);
            }
        }
        Err(e) => {
            bad += 1;
            let lines = src.bytes().filter(|&b| b == b'\n').count() as u32 + 1;
            assert!(e.line >= 1 && e.line <= lines, "line {} of {lines}", e.line);
            assert!(!e.msg.is_empty());
        }
    };
    // Token soup, bare and inside a function body.
    for round in 0..6000 {
        let n = 1 + rng.below(40);
        let mut src = String::new();
        for _ in 0..n {
            src.push_str(pick(&mut rng, &SOUP));
            src.push(' ');
        }
        if round % 2 == 0 {
            src = format!("fn main(input) {{ let x = 0; {src} }}");
        }
        try_source(&src, &mut rng);
    }
    // The bundled targets with random bytes changed, removed and inserted.
    for t in targets::TARGETS.iter() {
        for _ in 0..400 {
            let mut bytes = t.source.as_bytes().to_vec();
            let rounds = 1 + rng.below(3);
            for _ in 0..rounds {
                mutate_once(&mut rng, &mut bytes, None);
            }
            try_source(&String::from_utf8_lossy(&bytes), &mut rng);
        }
    }
    // Raw bytes, multi-byte characters and unterminated literals.
    for _ in 0..3000 {
        let n = rng.below(60);
        let bytes: Vec<u8> = (0..n).map(|_| rng.next_u64() as u8).collect();
        try_source(&String::from_utf8_lossy(&bytes), &mut rng);
    }
    for src in [
        "",
        "\u{e9}",
        "fn main(i) { return '\u{e9}'; }",
        "fn main(i) { return \"\\x",
        "'",
        "\"\\",
        "0x",
        "fn main(i) { return \"\\x\u{e9}\"; }",
    ] {
        try_source(src, &mut rng);
    }
    assert!(ok > 100 && bad > 2000, "{ok} compiled, {bad} rejected");
}

#[test]
fn nesting_is_limited_instead_of_overflowing_the_stack() {
    let wrap = |e: &str| format!("fn main(i) {{ return {e}; }}");
    let nested = |open: &str, close: &str, n: usize| {
        wrap(&format!("{}1{}", open.repeat(n), close.repeat(n)))
    };
    // Well inside the limit: compiles and computes the right value.
    let p = Program::compile(&nested("(", ")", 50)).unwrap();
    assert_eq!(check_run(&p, b""), Outcome::Ok(1));
    let sum = wrap(&vec!["1"; 100].join(" + "));
    assert_eq!(
        check_run(&Program::compile(&sum).unwrap(), b""),
        Outcome::Ok(100)
    );
    // Far beyond it, every recursive construct is a compile error.
    let n = 100_000;
    assert!(n > MAX_NESTING);
    let mut deep = vec![
        nested("(", ")", n),
        nested("-", "", n),
        nested("!~", "", n),
        nested("i[", "]", n),
        nested("len(", ")", n),
        wrap(&vec!["1"; n].join(" + ")),
        wrap(&vec!["1"; n].join(" && ")),
        wrap(&format!("i{}", "[0]".repeat(n))),
        format!(
            "fn main(i) {{ {} {} return 0; }}",
            "if 1 {".repeat(n),
            "}".repeat(n)
        ),
        format!(
            "fn main(i) {{ {} {} return 0; }}",
            "while 1 {".repeat(n),
            "}".repeat(n)
        ),
        format!(
            "fn main(i) {{ if 0 {{ }} {} return 0; }}",
            "else if 0 { }".repeat(n)
        ),
    ];
    deep.push(nested("(", "", n));
    for src in &deep {
        let e = Program::compile(src).expect_err("must be rejected");
        assert_eq!(e.msg, "nesting too deep", "{}", &src[..40]);
    }
}
