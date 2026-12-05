//! End-to-end checks on the bundled targets. Every budget below is a fixed
//! number of executions with a fixed seed, so results do not depend on speed.
//! The seeds for `regex`, `checksums` and `chunks` are ones known to find the
//! bug early; other seeds can need far more executions (see the README table).

use gorsefuzz::coverage::Feature;
use gorsefuzz::dedup::crash_id;
use gorsefuzz::lang::vm::{CrashKind, Outcome, crc32};
use gorsefuzz::minimize::cmin;
use gorsefuzz::parallel::{self, Limit};
use gorsefuzz::{Config, Fuzzer, Program, Schedule, targets};
use std::collections::HashSet;

fn prog(name: &str) -> Program {
    Program::compile(targets::by_name(name).unwrap().source).unwrap()
}

/// Fuzzes until the first non-timeout crash or the budget; returns the exec count.
fn first_bug(name: &str, cfg: Config, budget: u64) -> Option<(u64, Vec<u8>)> {
    let p = prog(name);
    let mut f = Fuzzer::new(&p, cfg);
    while f.execs < budget {
        f.fuzz_until(f.execs + 1000);
        if let Some(c) = f
            .crashes
            .iter()
            .find(|c| c.crash.kind != CrashKind::Timeout)
        {
            return Some((c.found_at, c.input.clone()));
        }
    }
    None
}

const FULL: Config = Config {
    schedule: Schedule::Fast,
    cmplog: true,
    dict: true,
    bypass: false,
    feedback: true,
    seed: 1,
};

#[test]
fn finds_the_maze_bug() {
    assert!(first_bug("maze", FULL, 60_000).is_some());
}

#[test]
fn finds_the_json_off_by_one() {
    assert!(first_bug("json", FULL, 400_000).is_some());
}

#[test]
fn finds_the_regex_frame_overflow() {
    let (_, input) = first_bug("regex", Config { seed: 10, ..FULL }, 100_000).expect("bug found");
    let p = prog("regex");
    let crash = match Fuzzer::new(&p, FULL).probe(&input).0 {
        Outcome::Crash(c) => c,
        o => panic!("{o:?}"),
    };
    assert_eq!((crash.kind, crash.line), (CrashKind::OutOfBounds, 65));
}

#[test]
fn finds_a_lava_bug() {
    assert!(first_bug("lava", FULL, 60_000).is_some());
}

#[test]
fn finds_the_nested_checksum_bug_with_bypass() {
    let cfg = Config {
        bypass: true,
        seed: 3,
        ..FULL
    };
    let (_, input) = first_bug("checksums", cfg, 20_000).expect("bug found");
    // The reported input must crash without any bypass.
    let p = prog("checksums");
    let mut f = Fuzzer::new(&p, Config::default());
    assert!(
        matches!(f.probe(&input).0, Outcome::Crash(c) if c.kind == CrashKind::OutOfBounds && c.line == 12)
    );
}

/// Sites of the `checksums` target that compare a CRC, by source line.
fn force_crc_sites(f: &mut Fuzzer, p: &Program) {
    f.forced = p.cmp_lines.iter().map(|&l| l == 27 || l == 41).collect();
    assert_eq!(f.forced.iter().filter(|&&x| x).count(), 2);
}

#[test]
fn repair_fixes_nested_checksums_in_dependency_order() {
    // Three records (two empty, one "deep" with tag 'z') and four wrong CRCs.
    // The record check is one site executed three times, and fixing a record
    // CRC invalidates the CRC of the whole message again.
    let mut msg = b"NC\x03".to_vec();
    msg.extend_from_slice(b"\x00\x11\x11\x11\x11");
    msg.extend_from_slice(b"\x00\x22\x22\x22\x22");
    msg.extend_from_slice(b"\x06deepzQ\x33\x33\x33\x33");
    msg.extend_from_slice(b"\x44\x44\x44\x44");
    let p = prog("checksums");
    let mut f = Fuzzer::new(&p, FULL);
    assert_eq!(
        f.probe(&msg).0,
        Outcome::Ok(1),
        "the broken message must be rejected"
    );
    force_crc_sites(&mut f, &p);
    let fixed = f.repair(&msg).expect("repairable");
    assert_eq!(fixed.len(), msg.len());
    assert_eq!(
        &fixed[4..8],
        &[0, 0, 0, 0],
        "CRC-32 of an empty payload is 0"
    );
    assert_eq!(&fixed[20..24], &crc32(b"deepzQ").to_le_bytes());
    let n = fixed.len();
    assert_eq!(&fixed[n - 4..], &crc32(&fixed[..n - 4]).to_le_bytes());
    // A fresh fuzzer, with nothing forced, crashes on the repaired message.
    assert!(
        matches!(Fuzzer::new(&p, FULL).probe(&fixed).0, Outcome::Crash(c) if c.kind == CrashKind::OutOfBounds && c.line == 12)
    );
}

#[test]
fn minimizing_a_checksummed_crash_keeps_the_checksums_valid() {
    // A valid message with 40 unused bytes between the last record and the
    // CRC of the whole message.
    let payload = b"deepzQ";
    let mut msg = b"NC\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    msg.push(payload.len() as u8);
    msg.extend_from_slice(payload);
    msg.extend_from_slice(&crc32(payload).to_le_bytes());
    msg.extend_from_slice(&[b'.'; 40]);
    let whole = crc32(&msg);
    msg.extend_from_slice(&whole.to_le_bytes());
    let p = prog("checksums");
    let id_of = |d: &[u8]| match Fuzzer::new(&p, FULL).probe(d).0 {
        Outcome::Crash(c) => Some(crash_id(&c)),
        Outcome::Ok(_) => None,
    };
    let want = id_of(&msg).expect("valid message crashes");
    // Without bypass every deletion breaks a CRC, so nothing can be removed.
    assert_eq!(Fuzzer::new(&p, FULL).minimize_crash(&msg), msg);
    // Both CRC comparisons are recognised from the valid message alone.
    let mut f = Fuzzer::new(&p, FULL);
    f.find_checksums(&msg);
    let found = f.forced.clone();
    force_crc_sites(&mut f, &p);
    assert_eq!(found, f.forced);
    let min = f.minimize_crash(&msg);
    assert_eq!(min.len(), msg.len() - 40, "only the unused bytes can go");
    assert_eq!(
        id_of(&min),
        Some(want),
        "the minimized message must crash with valid checksums"
    );
}

#[test]
fn finds_the_chunk_palette_overflow_with_bypass() {
    let cfg = Config {
        bypass: true,
        seed: 1,
        ..FULL
    };
    let (_, input) = first_bug("chunks", cfg, 100_000).expect("bug found");
    let p = prog("chunks");
    assert!(
        matches!(Fuzzer::new(&p, FULL).probe(&input).0, Outcome::Crash(c) if c.kind == CrashKind::OutOfBounds)
    );
    // Without bypass the same campaign never gets past the chunk CRCs.
    assert!(first_bug("chunks", Config { seed: 1, ..FULL }, 100_000).is_none());
}

#[test]
fn a_seed_replays_exactly() {
    let a = first_bug("lava", FULL, 60_000);
    let b = first_bug("lava", FULL, 60_000);
    assert_eq!(a, b);
    let p = prog("json");
    let run = |seed| {
        let mut f = Fuzzer::new(&p, Config { seed, ..FULL });
        f.fuzz_until(20_000);
        f.corpus
            .entries
            .iter()
            .map(|e| e.data.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(run(5), run(5));
    assert_ne!(run(5), run(6));
    // Cutting a campaign into many short calls must not change it.
    let mut whole = Fuzzer::new(&p, FULL);
    whole.fuzz_until(20_000);
    let mut pieces = Fuzzer::new(&p, FULL);
    let mut until = 0;
    while pieces.execs < 20_000 {
        until += 137;
        pieces.fuzz_until(until.min(20_000));
    }
    let state = |f: &Fuzzer| {
        (
            f.execs,
            f.corpus
                .entries
                .iter()
                .map(|e| e.data.clone())
                .collect::<Vec<_>>(),
            f.crashes
                .iter()
                .map(|c| (c.id, c.found_at))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(state(&whole), state(&pieces));
}

#[test]
fn cmplog_is_what_opens_the_maze() {
    let off = Config {
        cmplog: false,
        dict: false,
        ..FULL
    };
    assert!(first_bug("maze", off, 60_000).is_none());
}

#[test]
fn coverage_feedback_beats_blind_mutation_on_json() {
    // Same seed, same mutators, no CmpLog and no dictionary on either side.
    let guided = Config {
        cmplog: false,
        dict: false,
        ..FULL
    };
    let blind = Config {
        feedback: false,
        ..guided
    };
    let p = prog("json");
    let mut b = Fuzzer::new(&p, blind);
    b.fuzz_until(300_000);
    assert_eq!(b.corpus.len(), 1, "a blind run keeps only its seed");
    assert!(b.crashes.is_empty());
    let mut g = Fuzzer::new(&p, guided);
    g.fuzz_until(300_000);
    assert!(
        g.crashes
            .iter()
            .any(|c| c.crash.kind == CrashKind::OutOfBounds && c.crash.line == 35)
    );
    assert!(
        g.virgin.count_edges() > 100,
        "{} edges",
        g.virgin.count_edges()
    );
}

#[test]
fn tmin_result_is_one_minimal() {
    let p = prog("json");
    let (_, input) = first_bug("json", FULL, 400_000).unwrap();
    let mut f = Fuzzer::new(&p, FULL);
    let want = match f.probe(&input).0 {
        Outcome::Crash(c) => crash_id(&c),
        o => panic!("{o:?}"),
    };
    let min = f.minimize_crash(&input);
    assert!(min.len() <= input.len());
    let id_of = |f: &mut Fuzzer, d: &[u8]| match f.probe(d).0 {
        Outcome::Crash(c) => Some(crash_id(&c)),
        Outcome::Ok(_) => None,
    };
    assert_eq!(
        id_of(&mut f, &min),
        Some(want),
        "minimized input lost the crash"
    );
    for i in 0..min.len() {
        let mut d = min.clone();
        d.remove(i);
        assert_ne!(
            id_of(&mut f, &d),
            Some(want),
            "byte {i} of {:?} was removable",
            String::from_utf8_lossy(&min)
        );
    }
}

#[test]
fn cmin_preserves_total_coverage() {
    let p = prog("json");
    let mut f = Fuzzer::new(&p, FULL);
    f.fuzz_until(30_000);
    let inputs: Vec<Vec<u8>> = f.corpus.entries.iter().map(|e| e.data.clone()).collect();
    let entries: Vec<(usize, Vec<Feature>)> =
        inputs.iter().map(|d| (d.len(), f.probe(d).1)).collect();
    let keep = cmin(&entries);
    let all: HashSet<Feature> = entries.iter().flat_map(|e| e.1.iter().copied()).collect();
    let kept: HashSet<Feature> = keep
        .iter()
        .flat_map(|&i| entries[i].1.iter().copied())
        .collect();
    assert_eq!(all, kept);
    assert!(
        keep.len() < inputs.len(),
        "{} of {}",
        keep.len(),
        inputs.len()
    );
}

#[test]
fn parallel_workers_share_and_find() {
    let p = prog("maze");
    let limit = Limit {
        time: None,
        execs: Some(200_000),
        first_crash: true,
    };
    let r = parallel::run(&p, FULL, 3, &[], limit, &|_| {});
    assert_eq!(r.worker_execs.len(), 3);
    assert!(r.crashes.iter().any(|c| c.crash.kind == CrashKind::Assert));
}

#[test]
fn one_worker_with_an_exec_limit_replays_exactly() {
    let p = prog("json");
    let limit = Limit {
        time: None,
        execs: Some(30_000),
        first_crash: false,
    };
    let a = parallel::run(&p, FULL, 1, &[], limit, &|_| {});
    let b = parallel::run(&p, FULL, 1, &[], limit, &|_| {});
    assert!(a.execs >= 30_000 && a.execs == b.execs);
    assert_eq!(a.corpus, b.corpus);
    assert!(a.corpus.len() > 20);
    let ids = |r: &parallel::RunResult| {
        r.crashes
            .iter()
            .map(|c| (c.id, c.found_at, c.input.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&a), ids(&b));
    assert!(!a.crashes.is_empty());
}

#[test]
fn the_json_bug_is_reported_under_one_id() {
    // The overflow sits in `string`, below `value`, which calls itself from
    // two places. A campaign reaches it through many of those chains.
    let p = prog("json");
    let mut f = Fuzzer::new(&p, FULL);
    f.fuzz_until(300_000);
    let hits: Vec<_> = f
        .crashes
        .iter()
        .map(|c| (c.crash.kind, c.crash.line))
        .collect();
    assert_eq!(hits, vec![(CrashKind::OutOfBounds, 35)]);
    // Its stack is folded to main -> value -> string.
    let c = &f.crashes[0].crash;
    let names: Vec<&str> = gorsefuzz::dedup::fold_recursion(&c.stack)
        .iter()
        .map(|fr| p.funcs[fr.func as usize].name.as_str())
        .collect();
    assert_eq!(names, ["main", "value", "string"]);
}

/// Fuzzes a one-comparison target with input-to-state only and a budget far
/// too small for havoc; returns whether the assertion behind it was reached.
fn i2s_solves(condition: &str) -> bool {
    let src = format!(
        "fn main(input) {{ if len(input) < 16 {{ return 0; }} if {condition} {{ assert(0); }} return 1; }}"
    );
    let p = Program::compile(&src).unwrap();
    let cfg = Config {
        dict: false,
        ..FULL
    };
    let mut f = Fuzzer::new(&p, cfg);
    f.add_seed(b"0123456789abcdef");
    f.fuzz_until(400);
    f.crashes.iter().any(|c| c.crash.kind == CrashKind::Assert)
}

#[test]
fn input_to_state_solves_every_width_and_byte_order() {
    for condition in [
        "input[5] == 0xA7",
        "u16le(input, 3) == 0xBEA7",
        "u16be(input, 3) == 0xBEA7",
        "u32le(input, 5) == 0xC0DEF00D",
        "u32be(input, 5) == 0xC0DEF00D",
        // The constant on the left.
        "0xC0DEF00D == u32be(input, 9)",
        // 64-bit values assembled from two reads, low word first and last.
        "(u32le(input, 2) | (u32le(input, 6) << 32)) == 0x1122334455667788",
        "((u32be(input, 2) << 32) | u32be(input, 6)) == 0x1122334455667788",
        // Ordered comparisons need the neighbours of the operand.
        "u16le(input, 1) > 0x7A31 && u16le(input, 1) < 0x7A33",
        "u32be(input, 4) >= 0x7FEEDDCC && u32be(input, 4) <= 0x7FEEDDCC",
        // Byte strings.
        "slice(input, 6, 5) == \"gorse\"",
    ] {
        assert!(i2s_solves(condition), "{condition}");
    }
    // What input-to-state cannot see is not solved by luck in this budget:
    // the operand is a transformed input value.
    assert!(!i2s_solves("(u32le(input, 5) ^ 0x5A5A5A5A) == 0xC0DEF00D"));
}
