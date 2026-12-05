//! Parallel workers sharing a corpus. Each worker owns a fuzzer and a VM; every
//! `SYNC_EXECS` executions it publishes the entries it found and imports the
//! ones other workers published (keeping only those new to it), like AFL's
//! `-M/-S` sync. With one worker the run is fully deterministic for a seed.

use crate::fuzzer::{Config, CrashRecord, Fuzzer};
use crate::lang::compiler::Program;
use crate::rng::splitmix64;
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const SYNC_EXECS: u64 = 2000;
pub const MAX_WORKERS: usize = 64;

#[derive(Debug, Clone, Copy, Default)]
pub struct Limit {
    pub time: Option<Duration>,
    pub execs: Option<u64>,
    /// Stop at the first crash.
    pub first_crash: bool,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub elapsed: f64,
    pub execs: u64,
    pub corpus: usize,
    pub crashes: usize,
}

pub struct RunResult {
    pub crashes: Vec<CrashRecord>,
    /// Every entry any worker kept, without duplicates.
    pub corpus: Vec<Vec<u8>>,
    /// Comparison sites that checksum bypass forced, over all workers.
    pub forced: Vec<bool>,
    pub execs: u64,
    pub worker_execs: Vec<u64>,
    pub elapsed: f64,
    pub edges: usize,
}

#[derive(Default)]
struct Shared {
    inputs: Vec<(usize, Vec<u8>)>,
    crashes: Vec<CrashRecord>,
    crash_ids: HashSet<u64>,
}

pub fn worker_seed(seed: u64, w: usize) -> u64 {
    if w == 0 {
        seed
    } else {
        splitmix64(seed ^ (w as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }
}

pub fn run(
    prog: &Program,
    cfg: Config,
    workers: usize,
    seeds: &[Vec<u8>],
    limit: Limit,
    progress: &(dyn Fn(&Status) + Sync),
) -> RunResult {
    let workers = workers.clamp(1, MAX_WORKERS);
    let shared = Mutex::new(Shared::default());
    let total = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let start = Instant::now();
    let mut results: Vec<(u64, usize, Vec<bool>)> = Vec::new();
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                let (shared, total, stop) = (&shared, &total, &stop);
                s.spawn(move || {
                    let mut f = Fuzzer::new(
                        prog,
                        Config {
                            seed: worker_seed(cfg.seed, w),
                            ..cfg
                        },
                    );
                    for sd in seeds {
                        f.add_seed(sd);
                    }
                    let mut published = 0usize;
                    let mut cursor = 0usize;
                    let mut crashes_sent = 0usize;
                    let mut last = 0u64;
                    loop {
                        let mut step = SYNC_EXECS;
                        if let Some(max) = limit.execs {
                            let done = total.load(Ordering::Relaxed);
                            step =
                                step.min(max.saturating_sub(done).div_ceil(workers as u64).max(1));
                        }
                        f.fuzz_until(f.execs + step);
                        total.fetch_add(f.execs - last, Ordering::Relaxed);
                        last = f.execs;
                        {
                            let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                            for e in &f.corpus.entries[published..] {
                                sh.inputs.push((w, e.data.clone()));
                            }
                            for c in &f.crashes[crashes_sent..] {
                                if sh.crash_ids.insert(c.id) {
                                    sh.crashes.push(c.clone());
                                }
                            }
                            crashes_sent = f.crashes.len();
                            let incoming: Vec<Vec<u8>> = sh.inputs[cursor..]
                                .iter()
                                .filter(|(from, _)| *from != w)
                                .map(|(_, d)| d.clone())
                                .collect();
                            cursor = sh.inputs.len();
                            drop(sh);
                            // A blind worker keeps every input it is handed, so
                            // it must not be handed the other workers' seeds.
                            if cfg.feedback {
                                for d in incoming {
                                    f.try_input(&d, None);
                                }
                            }
                            published = f.corpus.len();
                            // Crashes found while importing are published next round.
                        }
                        let done = total.load(Ordering::Relaxed);
                        let crashed = !shared
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .crashes
                            .is_empty();
                        let out_of_time = limit.time.is_some_and(|t| start.elapsed() >= t);
                        let out_of_execs = limit.execs.is_some_and(|m| done >= m);
                        if out_of_time || out_of_execs || (limit.first_crash && crashed) {
                            stop.store(true, Ordering::Relaxed);
                        }
                        if w == 0 {
                            let sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                            progress(&Status {
                                elapsed: start.elapsed().as_secs_f64(),
                                execs: done,
                                corpus: f.corpus.len(),
                                crashes: sh.crashes.len(),
                            });
                        }
                        if stop.load(Ordering::Relaxed) {
                            let mut sh = shared.lock().unwrap_or_else(|e| e.into_inner());
                            for c in &f.crashes[crashes_sent..] {
                                if sh.crash_ids.insert(c.id) {
                                    sh.crashes.push(c.clone());
                                }
                            }
                            break;
                        }
                    }
                    (f.execs, f.virgin.count_edges(), f.forced)
                })
            })
            .collect();
        for h in handles {
            if let Ok(r) = h.join() {
                results.push(r);
            }
        }
    });
    let sh = shared.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut crashes = sh.crashes;
    crashes.sort_by_key(|c| c.found_at);
    let mut seen = HashSet::new();
    let corpus = sh
        .inputs
        .into_iter()
        .map(|(_, d)| d)
        .filter(|d| seen.insert(d.clone()))
        .collect();
    let sites = results.iter().map(|r| r.2.len()).max().unwrap_or(0);
    let forced = (0..sites)
        .map(|i| results.iter().any(|r| r.2.get(i) == Some(&true)))
        .collect();
    RunResult {
        crashes,
        corpus,
        forced,
        execs: results.iter().map(|r| r.0).sum(),
        worker_execs: results.iter().map(|r| r.0).collect(),
        elapsed: start.elapsed().as_secs_f64(),
        edges: results.iter().map(|r| r.1).max().unwrap_or(0),
    }
}
