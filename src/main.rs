//! Command-line interface.

mod bench;

use gorsefuzz::coverage::{MAP_SIZE, classify};
use gorsefuzz::lang::vm::{CrashKind, Outcome, Trace, Vm};
use gorsefuzz::minimize::cmin;
use gorsefuzz::mutate::MAX_INPUT;
use gorsefuzz::parallel::{self, Limit, Status};
use gorsefuzz::{Config, Fuzzer, Program, Schedule, targets};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage:
  gorsefuzz run <target> [--corpus DIR] [--crashes DIR] [--seed N] [--workers N]
                [--time 60s] [--execs N] [--schedule fast|explore|entropic]
                [--no-cmplog] [--no-dict] [--bypass] [--blind] [--first-crash]
  gorsefuzz tmin <target> <input> [-o FILE] [--bypass]
  gorsefuzz cmin <target> <dir> [-o DIR]
  gorsefuzz show-coverage <target> <input-or-dir>...
  gorsefuzz bench [--seeds N] [--execs N] [--threads N] [--targets a,b]
  gorsefuzz bench --speed [--secs N]
<target> is a source file or the name of a bundled target (maze, checksums,
chunks, json, regex, lava).";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("tmin") => cmd_tmin(&args[1..]),
        Some("cmin") => cmd_cmin(&args[1..]),
        Some("show-coverage") => cmd_show(&args[1..]),
        Some("bench") => bench::cmd_bench(&args[1..]),
        _ => Err(USAGE.to_string()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

struct Opts {
    pos: Vec<String>,
    kv: Vec<(String, String)>,
    flags: Vec<String>,
}

/// Splits arguments into options with a value, flags and positionals. An
/// option that is in neither list is an error: a mistyped `--exec 1000` must
/// not turn into a run with the default limits.
fn parse_opts(args: &[String], with_value: &[&str], flags: &[&str]) -> Result<Opts, String> {
    let mut o = Opts {
        pos: Vec::new(),
        kv: Vec::new(),
        flags: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if with_value.contains(&a.as_str()) {
            let v = args.get(i + 1).ok_or(format!("{a} needs a value"))?;
            o.kv.push((a.clone(), v.clone()));
            i += 2;
        } else {
            if a.starts_with('-') && a.len() > 1 {
                if !flags.contains(&a.as_str()) {
                    return Err(format!("unknown option {a}\n{USAGE}"));
                }
                o.flags.push(a.clone());
            } else {
                o.pos.push(a.clone());
            }
            i += 1;
        }
    }
    Ok(o)
}

impl Opts {
    fn get(&self, k: &str) -> Option<&str> {
        self.kv
            .iter()
            .rev()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    fn num(&self, k: &str, default: u64) -> Result<u64, String> {
        self.get(k).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("{k}: not a number: {v}"))
        })
    }
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let (num, mul) = if let Some(n) = s.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60.0)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600.0)
    } else {
        (s, 1.0)
    };
    let v: f64 = num.parse().map_err(|_| format!("bad duration: {s}"))?;
    // Negative, NaN and out-of-range values are errors, not panics.
    Duration::try_from_secs_f64(v * mul).map_err(|_| format!("bad duration: {s}"))
}

pub fn load_target(t: &str) -> Result<Program, String> {
    let src = match std::fs::read_to_string(t) {
        Ok(s) => s,
        Err(e) => match targets::by_name(t) {
            Some(b) => b.source.to_string(),
            None => return Err(format!("{t}: {e}")),
        },
    };
    Program::compile(&src).map_err(|e| format!("{t}: {e}"))
}

fn read_dir_inputs(dir: &Path) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for ent in rd.flatten() {
        let p = ent.path();
        // Hidden files are not inputs: editor and Finder droppings, and the
        // temporary files of a writer that was interrupted.
        let hidden = ent.file_name().as_encoded_bytes().first() == Some(&b'.');
        if p.is_file() && !hidden {
            let data = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            out.push((p, data));
        }
    }
    out.sort();
    Ok(out)
}

fn inputs_from(paths: &[String]) -> Result<Vec<(PathBuf, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for p in paths {
        let path = Path::new(p);
        if path.is_dir() {
            out.extend(read_dir_inputs(path)?);
        } else {
            out.push((
                path.to_path_buf(),
                std::fs::read(path).map_err(|e| format!("{p}: {e}"))?,
            ));
        }
    }
    Ok(out)
}

pub fn hex(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Writes a file so that it is either complete or absent: the bytes go to a
/// hidden temporary file in the same directory, which is then renamed.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, data)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x0100_0000_01b3)
    })
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let o = parse_opts(
        args,
        &[
            "--corpus",
            "--crashes",
            "--seed",
            "--workers",
            "--time",
            "--execs",
            "--schedule",
        ],
        &[
            "--no-cmplog",
            "--no-dict",
            "--bypass",
            "--blind",
            "--first-crash",
        ],
    )?;
    let [target] = &o.pos[..] else {
        return Err(USAGE.into());
    };
    let prog = load_target(target)?;
    let schedule = match o.get("--schedule") {
        Some(s) => Schedule::parse(s).ok_or(format!("unknown schedule {s}"))?,
        None => Schedule::Fast,
    };
    let blind = o.has("--blind");
    let cfg = Config {
        schedule,
        cmplog: !blind && !o.has("--no-cmplog"),
        dict: !blind && !o.has("--no-dict"),
        bypass: o.has("--bypass"),
        feedback: !blind,
        seed: o.num("--seed", 1)?,
    };
    let workers = o.num("--workers", 4)? as usize;
    let time = match o.get("--time") {
        Some(t) => Some(parse_duration(t)?),
        None if o.get("--execs").is_none() => Some(Duration::from_secs(60)),
        None => None,
    };
    let limit = Limit {
        time,
        execs: o.get("--execs").map(|_| o.num("--execs", 0)).transpose()?,
        first_crash: o.has("--first-crash"),
    };
    let corpus_dir = o.get("--corpus").map(PathBuf::from);
    let mut seeds = Vec::new();
    if let Some(d) = &corpus_dir {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        for (p, mut data) in read_dir_inputs(d)? {
            if data.len() > MAX_INPUT {
                eprintln!(
                    "{}: {} bytes, only the first {MAX_INPUT} are used",
                    p.display(),
                    data.len()
                );
                data.truncate(MAX_INPUT);
            }
            seeds.push(data);
        }
    }
    eprintln!(
        "fuzzing {target}: {} seeds, {} workers, schedule {}, cmplog {}, dict {}, bypass {}",
        seeds.len(),
        workers.clamp(1, parallel::MAX_WORKERS),
        schedule.name(),
        cfg.cmplog,
        cfg.dict,
        cfg.bypass
    );
    let progress = |s: &Status| {
        eprint!(
            "\r{:7.1}s  execs {:>10}  ({:>8.0}/s)  corpus {:>5}  crashes {:>3}",
            s.elapsed,
            s.execs,
            s.execs as f64 / s.elapsed.max(1e-9),
            s.corpus,
            s.crashes
        );
    };
    let r = parallel::run(&prog, cfg, workers, &seeds, limit, &progress);
    eprintln!();
    println!(
        "execs {} in {:.1}s ({:.0}/s), edges {}, corpus {}",
        r.execs,
        r.elapsed,
        r.execs as f64 / r.elapsed.max(1e-9),
        r.edges,
        r.corpus.len()
    );
    if let Some(d) = &corpus_dir {
        for c in &r.corpus {
            let p = d.join(format!("id-{:016x}", fnv(c)));
            if !p.exists() {
                write_atomic(&p, c)?;
            }
        }
    }
    let crash_dir = o
        .get("--crashes")
        .map(PathBuf::from)
        .or_else(|| corpus_dir.as_ref().map(|d| d.with_file_name("crashes")));
    let mut f = Fuzzer::new(&prog, cfg);
    f.forced = r.forced.clone();
    for c in &r.crashes {
        // Minimizing a timeout costs a full step budget per candidate.
        let min = if c.crash.kind == CrashKind::Timeout {
            c.input.clone()
        } else {
            f.minimize_crash(&c.input)
        };
        println!(
            "crash {:016x}: {} at line {} after {} execs{}",
            c.id,
            c.crash.kind.name(),
            c.crash.line,
            c.found_at,
            if c.repaired {
                " (checksums repaired)"
            } else {
                ""
            }
        );
        println!(
            "  input     ({:>4} bytes) {}",
            c.input.len(),
            hex(&c.input[..c.input.len().min(64)])
        );
        println!(
            "  minimized ({:>4} bytes) {}",
            min.len(),
            hex(&min[..min.len().min(64)])
        );
        if let Some(d) = &crash_dir {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            write_atomic(&d.join(format!("crash-{:016x}", c.id)), &c.input)?;
            write_atomic(&d.join(format!("crash-{:016x}.min", c.id)), &min)?;
        }
    }
    if r.crashes.is_empty() {
        println!("no crashes");
    }
    Ok(())
}

fn cmd_tmin(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, &["-o"], &["--bypass"])?;
    let [t, inp] = &o.pos[..] else {
        return Err(USAGE.into());
    };
    let prog = load_target(t)?;
    let data = std::fs::read(inp).map_err(|e| format!("{inp}: {e}"))?;
    let mut f = Fuzzer::new(&prog, Config::default());
    if matches!(f.probe(&data).0, Outcome::Ok(_)) {
        return Err(format!("{inp} does not crash {t}"));
    }
    if o.has("--bypass") {
        f.find_checksums(&data);
    }
    let min = f.minimize_crash(&data);
    println!("{} -> {} bytes: {}", data.len(), min.len(), hex(&min));
    let out = o
        .get("-o")
        .map(String::from)
        .unwrap_or(format!("{inp}.min"));
    write_atomic(Path::new(&out), &min)?;
    println!("wrote {out}");
    Ok(())
}

fn cmd_cmin(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, &["-o"], &[])?;
    let [t, dir] = &o.pos[..] else {
        return Err(USAGE.into());
    };
    let prog = load_target(t)?;
    let inputs = read_dir_inputs(Path::new(dir))?;
    let mut f = Fuzzer::new(&prog, Config::default());
    let entries: Vec<(usize, Vec<u32>)> = inputs
        .iter()
        .map(|(_, d)| (d.len(), f.probe(d).1))
        .collect();
    let keep = cmin(&entries);
    // `corpus/` gives `corpus.min` next to it, not a `.min` folder inside it.
    let out = match o.get("-o") {
        Some(p) => PathBuf::from(p),
        None => {
            let d: PathBuf = Path::new(dir).components().collect();
            let mut name = d.file_name().ok_or("cmin: give -o DIR")?.to_owned();
            name.push(".min");
            d.with_file_name(name)
        }
    };
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for &i in &keep {
        let name = inputs[i]
            .0
            .file_name()
            .map(|n| n.to_owned())
            .unwrap_or_default();
        write_atomic(&out.join(name), &inputs[i].1)?;
    }
    println!(
        "kept {} of {} inputs in {}",
        keep.len(),
        inputs.len(),
        out.display()
    );
    Ok(())
}

fn cmd_show(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, &[], &[])?;
    let Some(t) = o.pos.first() else {
        return Err(USAGE.into());
    };
    let prog = load_target(t)?;
    let src = match std::fs::read_to_string(t) {
        Ok(s) => s,
        Err(_) => targets::by_name(t)
            .map(|b| b.source.to_string())
            .unwrap_or_default(),
    };
    let inputs = inputs_from(&o.pos[1..])?;
    let mut hits = vec![0u32; prog.blocks.len()];
    let mut map = vec![0u8; MAP_SIZE];
    let mut vm = Vm::new(&prog);
    let mut edges = std::collections::HashSet::new();
    let mut feats = Vec::new();
    for (_, d) in &inputs {
        map.fill(0);
        let mut tr = Trace {
            map: &mut map,
            cmplog: None,
            block_hits: Some(&mut hits),
            forced: &[],
        };
        vm.run(d, &mut tr);
        classify(&mut map, &mut feats);
        edges.extend(feats.iter().map(|f| f / 8));
    }
    let mut line_hits = vec![None::<u32>; src.lines().count() + 2];
    for (b, &(_, line)) in prog.blocks.iter().enumerate() {
        let slot = &mut line_hits[line as usize];
        *slot = Some(slot.unwrap_or(0) + hits[b]);
    }
    for (i, l) in src.lines().enumerate() {
        let mark = match line_hits[i + 1] {
            None => "        ".to_string(),
            Some(0) => "   ---- ".to_string(),
            Some(n) => format!("{n:>7} "),
        };
        println!("{mark}| {l}");
    }
    let covered = prog
        .blocks
        .iter()
        .enumerate()
        .filter(|(b, _)| hits[*b] > 0)
        .count();
    println!(
        "{} inputs, {covered}/{} blocks, {} edges",
        inputs.len(),
        prog.blocks.len(),
        edges.len()
    );
    Ok(())
}
