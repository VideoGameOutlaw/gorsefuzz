//! WebAssembly exports for the browser page. The page drives one deterministic
//! worker: it calls `gf_step` once per animation frame and reads a JSON status
//! from a shared buffer. Nothing here is used by the native build.

use crate::Schedule;
use crate::coverage::MAP_SIZE;
use crate::fuzzer::{Config, Fuzzer};
use crate::lang::compiler::Program;
use crate::lang::vm::{CrashKind, Trace, Vm};
use crate::targets::TARGETS;
use std::cell::RefCell;
use std::fmt::Write as _;
use std::sync::OnceLock;

static PROGRAMS: OnceLock<Vec<Program>> = OnceLock::new();

fn programs() -> &'static [Program] {
    PROGRAMS.get_or_init(|| {
        TARGETS
            .iter()
            .filter_map(|t| Program::compile(t.source).ok())
            .collect()
    })
}

struct State {
    target: usize,
    fuzzer: Fuzzer<'static>,
    vm: Vm<'static>,
    block_hits: Vec<u32>,
    replayed: usize,
    minimized: Vec<Option<Vec<u8>>>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static OUT: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_out(s: String) {
    OUT.with(|o| *o.borrow_mut() = s);
}

#[unsafe(no_mangle)]
pub extern "C" fn gf_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn gf_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

/// Writes a JSON list of the bundled targets with their sources.
#[unsafe(no_mangle)]
pub extern "C" fn gf_targets() {
    let mut s = String::from("[");
    for (i, t) in TARGETS.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(
            s,
            "{{\"name\":{},\"bugs\":{},\"source\":{}}}",
            json_str(t.name),
            t.bugs,
            json_str(t.source)
        );
    }
    s.push(']');
    set_out(s);
}

#[unsafe(no_mangle)]
pub extern "C" fn gf_start(
    target: u32,
    seed: u32,
    schedule: u32,
    cmplog: u32,
    dict: u32,
    bypass: u32,
) {
    let progs = programs();
    let target = (target as usize).min(progs.len() - 1);
    let prog: &'static Program = &progs[target];
    let schedule = match schedule {
        1 => Schedule::Explore,
        2 => Schedule::Entropic,
        _ => Schedule::Fast,
    };
    let cfg = Config {
        schedule,
        cmplog: cmplog != 0,
        dict: dict != 0,
        bypass: bypass != 0,
        feedback: true,
        seed: seed as u64,
    };
    let st = State {
        target,
        fuzzer: Fuzzer::new(prog, cfg),
        vm: Vm::new(prog),
        block_hits: vec![0; prog.blocks.len()],
        replayed: 0,
        minimized: Vec::new(),
    };
    STATE.with(|s| *s.borrow_mut() = Some(st));
}

/// Runs `execs` more executions, then writes the status JSON.
#[unsafe(no_mangle)]
pub extern "C" fn gf_step(execs: u32) {
    STATE.with(|s| {
        let mut guard = s.borrow_mut();
        let Some(st) = guard.as_mut() else { return };
        let until = st.fuzzer.execs + execs as u64;
        st.fuzzer.fuzz_until(until);
        // Replay new corpus entries for the per-line heat map.
        let mut map = vec![0u8; MAP_SIZE];
        while st.replayed < st.fuzzer.corpus.len() {
            map.fill(0);
            let data = &st.fuzzer.corpus.entries[st.replayed].data;
            let mut tr = Trace {
                map: &mut map,
                cmplog: None,
                block_hits: Some(&mut st.block_hits),
                forced: &[],
            };
            st.vm.run(data, &mut tr);
            st.replayed += 1;
        }
        while st.minimized.len() < st.fuzzer.crashes.len() {
            let c = st.fuzzer.crashes[st.minimized.len()].clone();
            let min = if c.crash.kind == CrashKind::Timeout {
                None
            } else {
                Some(st.fuzzer.minimize_crash(&c.input))
            };
            st.minimized.push(min);
        }
        set_out(status(st));
    });
}

fn status(st: &State) -> String {
    let f = &st.fuzzer;
    let prog = &programs()[st.target];
    let mut line_hits = vec![-1i64; prog.num_lines() as usize + 1];
    for (b, &(_, line)) in prog.blocks.iter().enumerate() {
        let v = &mut line_hits[line as usize];
        *v = (*v).max(0) + st.block_hits[b] as i64;
    }
    let mut s = String::new();
    let _ = write!(
        s,
        "{{\"execs\":{},\"corpus\":{},\"edges\":{},\"features\":{},\"dict\":{},\"forced\":{},\"blocks\":{},\"blocksHit\":{},\"lineHits\":[",
        f.execs,
        f.corpus.len(),
        f.virgin.count_edges(),
        f.virgin.count_features(),
        f.dict.len(),
        f.forced.iter().filter(|&&x| x).count(),
        prog.blocks.len(),
        st.block_hits.iter().filter(|&&h| h > 0).count()
    );
    for (i, h) in line_hits.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{h}");
    }
    s.push_str("],\"crashes\":[");
    for (i, c) in f.crashes.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let min = st.minimized.get(i).cloned().flatten().unwrap_or_default();
        let _ = write!(
            s,
            "{{\"id\":\"{:016x}\",\"kind\":{},\"line\":{},\"foundAt\":{},\"repaired\":{},\"input\":{},\"minimized\":{}}}",
            c.id,
            json_str(c.crash.kind.name()),
            c.crash.line,
            c.found_at,
            c.repaired,
            json_str(&hex(&c.input)),
            json_str(&hex(&min))
        );
    }
    s.push_str("]}");
    s
}

fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 3);
    for (i, b) in d.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn json_str(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for ch in v.chars() {
        match ch {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}
