//! `gorsefuzz bench`: time-to-bug per target and configuration over several
//! seeds, and executions per second with 1, 2 and 4 workers.

use gorsefuzz::lang::vm::CrashKind;
use gorsefuzz::parallel::{self, Limit};
use gorsefuzz::{Config, Fuzzer, Program, Schedule, targets};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// (name, schedule, cmplog, dict, bypass, coverage feedback)
pub const CONFIGS: [(&str, Schedule, bool, bool, bool, bool); 8] = [
    (
        "blind (no coverage feedback)",
        Schedule::Fast,
        false,
        false,
        false,
        false,
    ),
    ("havoc only", Schedule::Fast, false, false, false, true),
    ("+dict", Schedule::Fast, false, true, false, true),
    ("+cmplog", Schedule::Fast, true, false, false, true),
    (
        "+cmplog +dict (fast)",
        Schedule::Fast,
        true,
        true,
        false,
        true,
    ),
    (
        "+cmplog +dict (explore)",
        Schedule::Explore,
        true,
        true,
        false,
        true,
    ),
    (
        "+cmplog +dict (entropic)",
        Schedule::Entropic,
        true,
        true,
        false,
        true,
    ),
    (
        "+cmplog +dict +bypass",
        Schedule::Fast,
        true,
        true,
        true,
        true,
    ),
];

struct Job {
    target: usize,
    config: usize,
    seed: u64,
}

#[derive(Clone, Copy)]
struct Res {
    first_exec: Option<u64>,
    first_secs: f64,
    bugs: usize,
}

fn one(prog: &Program, want: usize, cfg: Config, budget: u64) -> Res {
    let mut f = Fuzzer::new(prog, cfg);
    let start = Instant::now();
    let mut first: Option<(u64, f64)> = None;
    loop {
        f.fuzz_until(f.execs + 500);
        let bugs: Vec<_> = f
            .crashes
            .iter()
            .filter(|c| c.crash.kind != CrashKind::Timeout)
            .collect();
        if first.is_none()
            && let Some(c) = bugs.first()
        {
            first = Some((c.found_at, start.elapsed().as_secs_f64()));
        }
        if bugs.len() >= want || f.execs >= budget {
            return Res {
                first_exec: first.map(|x| x.0),
                first_secs: first.map_or(f64::INFINITY, |x| x.1),
                bugs: bugs.len(),
            };
        }
    }
}

fn median_u64(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    v[v.len() / 2]
}

pub fn cmd_bench(args: &[String]) -> Result<(), String> {
    let o = super::parse_opts(
        args,
        &["--seeds", "--execs", "--threads", "--targets", "--secs"],
        &["--speed"],
    )?;
    if !o.pos.is_empty() {
        return Err(super::USAGE.into());
    }
    if o.has("--speed") {
        return speed(o.num("--secs", 3)?);
    }
    let seeds = o.num("--seeds", 5)?;
    if seeds == 0 {
        return Err("--seeds must be at least 1".into());
    }
    let budget = o.num("--execs", 300_000)?;
    let threads = o.num("--threads", 4)?.clamp(1, 16) as usize;
    let progs: Vec<Program> = targets::TARGETS
        .iter()
        .map(|t| Program::compile(t.source).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let only: Option<Vec<&str>> = o.get("--targets").map(|v| v.split(',').collect());
    if let Some(bad) = only
        .iter()
        .flatten()
        .find(|n| targets::by_name(n).is_none())
    {
        return Err(format!("unknown target {bad}"));
    }
    let wanted = |t: usize| {
        only.as_ref()
            .is_none_or(|o| o.contains(&targets::TARGETS[t].name))
    };
    let mut jobs = Vec::new();
    for t in (0..progs.len()).filter(|&t| wanted(t)) {
        for c in 0..CONFIGS.len() {
            for s in 0..seeds {
                jobs.push(Job {
                    target: t,
                    config: c,
                    seed: 1000 + s,
                });
            }
        }
    }
    let results = Mutex::new(vec![None::<Res>; jobs.len()]);
    let next = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(j) = jobs.get(i) else { break };
                    let (_, schedule, cmplog, dict, bypass, feedback) = CONFIGS[j.config];
                    let cfg = Config {
                        schedule,
                        cmplog,
                        dict,
                        bypass,
                        feedback,
                        seed: j.seed,
                    };
                    let r = one(
                        &progs[j.target],
                        targets::TARGETS[j.target].bugs,
                        cfg,
                        budget,
                    );
                    results.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(r);
                    eprint!("\r{}/{} runs", i + 1, jobs.len());
                }
            });
        }
    });
    eprintln!();
    let results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    println!(
        "Budget {budget} executions per run, {seeds} seeds (1000..{}), one worker each.",
        1000 + seeds - 1
    );
    println!(
        "Median executions and seconds to the first bug; a dash means the median run did not find it.\n"
    );
    println!(
        "| target | configuration | found | median execs | median seconds | bugs found (median) |"
    );
    println!("|---|---|---|---|---|---|");
    for (t, target) in targets::TARGETS
        .iter()
        .enumerate()
        .filter(|&(t, _)| wanted(t))
    {
        for (c, conf) in CONFIGS.iter().enumerate() {
            let rs: Vec<Res> = jobs
                .iter()
                .zip(&results)
                .filter(|(j, _)| j.target == t && j.config == c)
                .filter_map(|(_, r)| *r)
                .collect();
            let found = rs.iter().filter(|r| r.first_exec.is_some()).count();
            let med = median_u64(
                rs.iter()
                    .map(|r| r.first_exec.unwrap_or(u64::MAX))
                    .collect(),
            );
            let mut secs: Vec<f64> = rs.iter().map(|r| r.first_secs).collect();
            secs.sort_by(f64::total_cmp);
            let med_s = secs[secs.len() / 2];
            let bugs = median_u64(rs.iter().map(|r| r.bugs as u64).collect());
            let (me, ms) = if med == u64::MAX {
                ("-".to_string(), "-".to_string())
            } else {
                (med.to_string(), format!("{med_s:.2}"))
            };
            println!(
                "| {} | {} | {}/{} | {} | {} | {}/{} |",
                target.name,
                conf.0,
                found,
                rs.len(),
                me,
                ms,
                bugs,
                target.bugs
            );
        }
    }
    Ok(())
}

fn speed(secs: u64) -> Result<(), String> {
    println!("| target | workers | execs/s (total) | execs/s per worker |");
    println!("|---|---|---|---|");
    for name in ["maze", "json", "regex"] {
        let t = targets::by_name(name).ok_or("missing target")?;
        let prog = Program::compile(t.source).map_err(|e| e.to_string())?;
        for workers in [1usize, 2, 4] {
            let cfg = Config {
                schedule: Schedule::Fast,
                cmplog: false,
                dict: false,
                bypass: false,
                feedback: true,
                seed: 7,
            };
            let limit = Limit {
                time: Some(Duration::from_secs(secs)),
                execs: None,
                first_crash: false,
            };
            let r = parallel::run(&prog, cfg, workers, &[], limit, &|_| {});
            let rate = r.execs as f64 / r.elapsed;
            println!(
                "| {name} | {workers} | {rate:.0} | {:.0} |",
                rate / workers as f64
            );
        }
    }
    Ok(())
}
