//! One fuzzing worker: execution, novelty, stages, crash handling and
//! checksum bypass with repair.

use crate::corpus::{Corpus, Entry, Schedule};
use crate::coverage::{Feature, MAP_SIZE, Virgin, classify};
use crate::dedup::crash_id;
use crate::lang::compiler::Program;
use crate::lang::parser::BinOp;
use crate::lang::vm::{CmpEntry, CmpVal, Crash, Outcome, Trace, Vm};
use crate::minimize::tmin;
use crate::mutate::{Dict, havoc, splice, splice_partner};
use crate::redqueen::{candidates, find_all, learn_tokens};
use crate::rng::Rng;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub schedule: Schedule,
    pub cmplog: bool,
    pub dict: bool,
    pub bypass: bool,
    /// Keep inputs that reach new coverage. Off is the blind baseline: only
    /// the seeds are ever mutated.
    pub feedback: bool,
    pub seed: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            schedule: Schedule::Fast,
            cmplog: true,
            dict: true,
            bypass: false,
            feedback: true,
            seed: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CrashRecord {
    pub id: u64,
    pub input: Vec<u8>,
    pub crash: Crash,
    pub found_at: u64,
    /// True when the input was found with checksum checks forced and then repaired.
    pub repaired: bool,
}

pub struct Fuzzer<'p> {
    pub cfg: Config,
    vm: Vm<'p>,
    map: Vec<u8>,
    features: Vec<Feature>,
    log: Vec<CmpEntry>,
    pub corpus: Corpus,
    pub virgin: Virgin,
    pub dict: Dict,
    pub rng: Rng,
    pub crashes: Vec<CrashRecord>,
    crash_ids: HashSet<u64>,
    pub execs: u64,
    pub forced: Vec<bool>,
    pub bypass_false_positives: u64,
    site_tokens: Vec<u8>,
    /// The entry being fuzzed and the havoc iterations it has left.
    current: Option<(usize, u32)>,
    mutants: u64,
}

const REPAIR_ROUNDS: usize = 32;
/// How many places a stored checksum value is looked for in one input.
const MAX_STORED_HITS: usize = 64;
/// How many executions of one comparison site are probed per CmpLog stage.
const MAX_PROBED_PER_SITE: u8 = 4;
/// With bypass on, one mutant in this many is traced to look for checksums.
const BYPASS_SAMPLE: u64 = 64;

pub const DEFAULT_SEED_INPUT: &[u8] = b"AAAAAAAAAAAAAAAA";

/// Result of one execution, after classification.
pub struct Exec {
    pub outcome: Outcome,
    pub steps: u64,
    pub path: u64,
    pub new_cov: bool,
}

impl<'p> Fuzzer<'p> {
    pub fn new(prog: &'p Program, cfg: Config) -> Fuzzer<'p> {
        Fuzzer {
            cfg,
            vm: Vm::new(prog),
            map: vec![0; MAP_SIZE],
            features: Vec::new(),
            log: Vec::new(),
            corpus: Corpus::default(),
            virgin: Virgin::default(),
            dict: Dict::default(),
            rng: Rng::new(cfg.seed),
            crashes: Vec::new(),
            crash_ids: HashSet::new(),
            execs: 0,
            forced: Vec::new(),
            bypass_false_positives: 0,
            site_tokens: Vec::new(),
            current: None,
            mutants: 0,
        }
    }

    pub fn program(&self) -> &'p Program {
        self.vm.program()
    }

    /// Runs one input; `cmplog` fills the comparison log; `forced` applies the
    /// checksum bypass. Leaves the run's features in `self.features`.
    fn run(&mut self, input: &[u8], cmplog: bool, forced: bool) -> Exec {
        self.map.fill(0);
        self.log.clear();
        self.execs += 1;
        let empty: [bool; 0] = [];
        let mut tr = Trace {
            map: &mut self.map,
            cmplog: if cmplog { Some(&mut self.log) } else { None },
            block_hits: None,
            forced: if forced { &self.forced } else { &empty },
        };
        let (outcome, steps) = self.vm.run(input, &mut tr);
        let path = classify(&mut self.map, &mut self.features);
        let new_cov = self.virgin.would_be_new(&self.features);
        Exec {
            outcome,
            steps,
            path,
            new_cov,
        }
    }

    /// Executes a candidate and keeps it if it is interesting.
    /// Returns true if it added an entry or a new crash.
    pub fn try_input(&mut self, input: &[u8], parent: Option<usize>) -> bool {
        let ex = self.run(input, false, true);
        self.corpus.observe(ex.path, &self.features, parent);
        match ex.outcome {
            Outcome::Crash(c) => self.on_crash(input, c),
            Outcome::Ok(_)
                if (ex.new_cov && self.cfg.feedback)
                    || self.corpus.is_empty()
                    || (parent.is_none() && !self.cfg.feedback) =>
            {
                self.virgin.merge(&self.features);
                let depth = parent
                    .map(|p| self.corpus.entries[p].depth + 1)
                    .unwrap_or(0);
                self.corpus.entries.push(Entry {
                    data: input.to_vec(),
                    features: self.features.clone(),
                    path: ex.path,
                    steps: ex.steps,
                    depth,
                    picked: 0,
                    found_at: self.execs,
                    i2s_done: false,
                    rare_hist: Vec::new(),
                    mutants: 0,
                });
                true
            }
            Outcome::Ok(_) => false,
        }
    }

    fn on_crash(&mut self, input: &[u8], c: Crash) -> bool {
        let bypassing = self.forced.iter().any(|&f| f);
        let (input, crash, repaired) = if bypassing {
            match self.repair(input) {
                Some(fixed) => match self.run(&fixed, false, false).outcome {
                    Outcome::Crash(real) => {
                        let changed = fixed != input;
                        (fixed, real, changed)
                    }
                    Outcome::Ok(_) => {
                        self.bypass_false_positives += 1;
                        return false;
                    }
                },
                None => {
                    self.bypass_false_positives += 1;
                    return false;
                }
            }
        } else {
            (input.to_vec(), c, false)
        };
        let id = crash_id(&crash);
        if !self.crash_ids.insert(id) {
            return false;
        }
        self.crashes.push(CrashRecord {
            id,
            input,
            crash,
            found_at: self.execs,
            repaired,
        });
        true
    }

    /// Patches every forced comparison so it holds without forcing, repeating
    /// until no forced comparison fails (nested checksums need several rounds).
    pub fn repair(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        let mut data = input.to_vec();
        for _ in 0..REPAIR_ROUNDS {
            self.run(&data, true, true);
            // The first execution of a forced site whose operands differ.
            let failing = self
                .log
                .iter()
                .enumerate()
                .find_map(|(k, e)| match (e.a, e.b) {
                    (CmpVal::Int(a), CmpVal::Int(b))
                        if a != b && self.forced.get(e.site as usize) == Some(&true) =>
                    {
                        Some((k, a, b))
                    }
                    _ => None,
                });
            let Some((k, a, b)) = failing else {
                return Some(data);
            };
            let site = self.log[k].site;
            // The stored value may occur more than once in the input: keep the
            // patch after which this very comparison holds.
            let mut fixed = None;
            for cand in patches_u32(&data, a, b)
                .into_iter()
                .chain(patches_u32(&data, b, a))
            {
                self.run(&cand, true, true);
                // The same comparison, not whatever a changed control flow
                // put at this place in the trace.
                if self
                    .log
                    .get(k)
                    .is_some_and(|e| e.site == site && e.a == e.b)
                {
                    fixed = Some(cand);
                    break;
                }
            }
            data = fixed?;
        }
        None
    }

    /// RedQueen stage for one entry: learn tokens, try input-to-state
    /// replacements, and find checksum comparisons when bypass is enabled.
    fn cmplog_stage(&mut self, idx: usize) {
        let data = self.corpus.entries[idx].data.clone();
        self.corpus.entries[idx].i2s_done = true;
        self.run(&data, true, true);
        let log = std::mem::take(&mut self.log);
        if self.cfg.dict {
            learn_tokens(&mut self.dict, &log, &mut self.site_tokens);
        }
        if self.cfg.cmplog {
            for cand in candidates(&data, &log, 256) {
                self.try_input(&cand, Some(idx));
            }
        }
        if self.cfg.bypass {
            self.detect_checksums(&data, &log);
        }
    }

    /// A comparison is a checksum check if one operand is a 32-bit value
    /// stored in the input and the other changes when other input bytes do.
    /// For every place the stored value occurs, a few bytes outside it are
    /// flipped one at a time: the site is forced if some flip leaves the stored
    /// operand alone and changes the other one.
    fn detect_checksums(&mut self, data: &[u8], log: &[CmpEntry]) {
        let sites = self.program().cmp_lines.len();
        if self.forced.len() < sites {
            self.forced.resize(sites, false);
        }
        let mut probed = vec![0u8; sites];
        for (k, e) in log.iter().enumerate() {
            if !matches!(e.op, BinOp::Eq | BinOp::Ne) || self.forced[e.site as usize] {
                continue;
            }
            let (CmpVal::Int(a), CmpVal::Int(b)) = (e.a, e.b) else {
                continue;
            };
            if a.max(b) < 0x100 || probed[e.site as usize] >= MAX_PROBED_PER_SITE {
                continue;
            }
            probed[e.site as usize] += 1;
            let sides = [(a, true), (b, false)];
            'site: for (stored, stored_is_a) in sides {
                if !(0x100..=u32::MAX as i64).contains(&stored) {
                    continue;
                }
                for be in [false, true] {
                    let mut pat = (stored as u32).to_le_bytes();
                    if be {
                        pat.reverse();
                    }
                    for off in find_all(data, &pat, MAX_STORED_HITS) {
                        // The operand must really be read from these bytes: a
                        // constant that also occurs in the input is not.
                        let mut m = data.to_vec();
                        m[off] ^= 0x55;
                        self.run(&m, true, true);
                        let reads_it =
                            self.log
                                .get(k)
                                .filter(|x| x.site == e.site)
                                .is_some_and(|x| {
                                    let now = if stored_is_a { x.a } else { x.b };
                                    now != CmpVal::Int(stored)
                                });
                        if !reads_it {
                            continue;
                        }
                        for p in probe_positions(data.len(), off) {
                            let mut m = data.to_vec();
                            m[p] ^= 0x55;
                            self.run(&m, true, true);
                            // Same position in the trace, so loops are told apart.
                            let Some(x) = self.log.get(k).filter(|x| x.site == e.site) else {
                                continue;
                            };
                            let (sa, sb) = if stored_is_a { (x.a, x.b) } else { (x.b, x.a) };
                            let other = if stored_is_a { e.b } else { e.a };
                            if sa == CmpVal::Int(stored) && sb != other {
                                self.forced[e.site as usize] = true;
                                break 'site;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Finds the checksum comparisons one input passes through and marks them
    /// as forced, without fuzzing. For minimizing a crash outside a campaign.
    pub fn find_checksums(&mut self, input: &[u8]) {
        let execs = self.execs;
        self.sample_checksums(input);
        self.execs = execs;
    }

    fn sample_checksums(&mut self, input: &[u8]) {
        self.run(input, true, true);
        let log = std::mem::take(&mut self.log);
        self.detect_checksums(input, &log);
    }

    pub fn add_seed(&mut self, input: &[u8]) {
        self.try_input(input, None);
    }

    /// Fuzzes until `self.execs >= until`.
    pub fn fuzz_until(&mut self, until: u64) {
        if self.corpus.is_empty() {
            self.add_seed(DEFAULT_SEED_INPUT);
            if self.corpus.is_empty() {
                // Every seed crashes; fuzz from a one-byte input regardless.
                self.corpus.entries.push(Entry {
                    data: vec![0],
                    features: Vec::new(),
                    path: 0,
                    steps: 1,
                    depth: 0,
                    picked: 0,
                    found_at: 0,
                    i2s_done: false,
                    rare_hist: Vec::new(),
                    mutants: 0,
                });
            }
        }
        while self.execs < until {
            // Resume the entry an earlier call stopped in, so that a campaign
            // does not depend on how it is cut into calls.
            let (idx, mut left) = match self.current.take() {
                Some(c) => c,
                None => {
                    let (idx, iters) = self.corpus.next(self.cfg.schedule, &mut self.rng);
                    if (self.cfg.cmplog || self.cfg.dict || self.cfg.bypass)
                        && !self.corpus.entries[idx].i2s_done
                    {
                        self.cmplog_stage(idx);
                    }
                    (idx, iters)
                }
            };
            while left > 0 {
                if self.execs >= until {
                    self.current = Some((idx, left));
                    return;
                }
                left -= 1;
                let n = self.corpus.len();
                let mut data = if self.rng.chance(1, 8)
                    && let Some(j) = splice_partner(&mut self.rng, idx, n)
                {
                    splice(
                        &mut self.rng,
                        &self.corpus.entries[idx].data,
                        &self.corpus.entries[j].data,
                    )
                } else {
                    self.corpus.entries[idx].data.clone()
                };
                let dict = if self.cfg.dict && !self.dict.is_empty() {
                    Some(&self.dict)
                } else {
                    None
                };
                havoc(&mut self.rng, &mut data, dict);
                if self.cfg.bypass {
                    // Corpus entries alone can miss a check: an input that
                    // fails it adds no coverage and is never kept. So every
                    // few mutants are traced as well.
                    self.mutants += 1;
                    if self.mutants.is_multiple_of(BYPASS_SAMPLE) {
                        self.sample_checksums(&data);
                    }
                }
                self.try_input(&data, Some(idx));
            }
        }
    }

    /// Minimizes a crashing input while keeping its crash id. With forced
    /// checksum sites, candidates are judged after repair, so bytes can be
    /// removed even though every removal invalidates the stored checksums; the
    /// result is the repaired form of the smallest candidate.
    /// Its executions are not counted as campaign executions.
    pub fn minimize_crash(&mut self, input: &[u8]) -> Vec<u8> {
        let execs = self.execs;
        let out = self.minimize(input);
        self.execs = execs;
        out
    }

    fn minimize(&mut self, input: &[u8]) -> Vec<u8> {
        let want = match self.run(input, false, false).outcome {
            Outcome::Crash(c) => crash_id(&c),
            Outcome::Ok(_) => return input.to_vec(),
        };
        if !self.forced.iter().any(|&f| f) {
            return tmin(input, |cand| self.crashes_as(cand, want)).0;
        }
        let (out, _) = tmin(input, |cand| {
            self.repair(cand)
                .is_some_and(|fixed| self.crashes_as(&fixed, want))
        });
        match self.repair(&out) {
            Some(fixed) if self.crashes_as(&fixed, want) => fixed,
            _ => input.to_vec(),
        }
    }

    fn crashes_as(&mut self, input: &[u8], id: u64) -> bool {
        matches!(self.run(input, false, false).outcome, Outcome::Crash(ref c) if crash_id(c) == id)
    }

    /// Runs one input without side effects on the campaign state, returning
    /// its outcome and features.
    pub fn probe(&mut self, input: &[u8]) -> (Outcome, Vec<Feature>) {
        let ex = self.run(input, false, false);
        self.execs -= 1;
        (ex.outcome, self.features.clone())
    }
}

/// Every way to replace a 32-bit `from` stored in `data` (little or big
/// endian) with `to`.
fn patches_u32(data: &[u8], from: i64, to: i64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if !(0..=u32::MAX as i64).contains(&from) || !(0..=u32::MAX as i64).contains(&to) {
        return out;
    }
    for be in [false, true] {
        let mut p = (from as u32).to_le_bytes();
        let mut q = (to as u32).to_le_bytes();
        if be {
            p.reverse();
            q.reverse();
        }
        for at in find_all(data, &p, MAX_STORED_HITS) {
            let mut cand = data.to_vec();
            cand[at..at + 4].copy_from_slice(&q);
            out.push(cand);
        }
    }
    out
}

/// Up to six input positions outside the four bytes at `off`: the two bytes
/// just before the field (checksums usually cover what precedes them) and four
/// spread over the rest of the input.
fn probe_positions(len: usize, off: usize) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let spread = [0, len / 3, 2 * len / 3, len.saturating_sub(1)];
    for p in [off.wrapping_sub(1), off.wrapping_sub(2)]
        .into_iter()
        .chain(spread)
    {
        if p < len && !(off..off + 4).contains(&p) && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}
