//! The corpus and its power schedules.
//!
//! * `Explore` is AFL's default score: faster, larger-coverage and deeper
//!   entries get more havoc iterations.
//! * `Fast` is AFLFast: the explore score times 2^s / f(path), where s is how
//!   often the entry was picked and f how often its path was executed, so rare
//!   paths get exponentially more energy as they are revisited.
//! * `Entropic` is libFuzzer's Entropic: each entry keeps a histogram of the
//!   rare features its mutants reached; its energy is the Shannon entropy of
//!   that histogram (with Laplace smoothing for unseen rare features), and
//!   entries are sampled in proportion to energy.

use crate::coverage::{Feature, MAP_SIZE};
use crate::rng::{Rng, ln};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Schedule {
    Explore,
    Fast,
    Entropic,
}

impl Schedule {
    pub fn parse(s: &str) -> Option<Schedule> {
        Some(match s {
            "explore" => Schedule::Explore,
            "fast" => Schedule::Fast,
            "entropic" => Schedule::Entropic,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Schedule::Explore => "explore",
            Schedule::Fast => "fast",
            Schedule::Entropic => "entropic",
        }
    }
}

/// Features hit fewer times than this, over the whole campaign, are rare.
pub const RARE_THRESHOLD: u16 = 256;
const HIST_CAP: usize = 128;
/// Most distinct paths whose execution count is kept. A long campaign on a
/// target with many paths would otherwise grow this table without bound;
/// paths first seen after it is full count as executed once.
pub const PATH_FREQ_CAP: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Entry {
    pub data: Vec<u8>,
    pub features: Vec<Feature>,
    pub path: u64,
    pub steps: u64,
    pub depth: u32,
    pub picked: u32,
    pub found_at: u64,
    pub i2s_done: bool,
    /// Rare feature → number of mutants of this entry that hit it.
    pub rare_hist: Vec<(Feature, u32)>,
    pub mutants: u64,
}

pub struct Corpus {
    pub entries: Vec<Entry>,
    pub path_freq: HashMap<u64, u32>,
    feat_freq: Vec<u16>,
    rare_count: usize,
    cursor: usize,
}

impl Default for Corpus {
    fn default() -> Self {
        Corpus {
            entries: Vec::new(),
            path_freq: HashMap::new(),
            feat_freq: vec![0; MAP_SIZE * 8],
            rare_count: 0,
            cursor: 0,
        }
    }
}

impl Corpus {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records one execution's path and features. `parent` gets credit for
    /// any rare features its mutant hit.
    pub fn observe(&mut self, path: u64, features: &[Feature], parent: Option<usize>) {
        if let Some(seen) = self.path_freq.get_mut(&path) {
            *seen = seen.saturating_add(1);
        } else if self.path_freq.len() < PATH_FREQ_CAP {
            self.path_freq.insert(path, 1);
        }
        for &f in features {
            let c = &mut self.feat_freq[f as usize];
            if *c == 0 {
                self.rare_count += 1;
            }
            *c = c.saturating_add(1);
            if *c == RARE_THRESHOLD {
                self.rare_count -= 1;
            }
            if *c < RARE_THRESHOLD
                && let Some(p) = parent
            {
                let h = &mut self.entries[p].rare_hist;
                if let Some((_, n)) = h.iter_mut().find(|(g, _)| *g == f) {
                    *n += 1;
                } else if h.len() < HIST_CAP {
                    h.push((f, 1));
                }
            }
        }
        if let Some(p) = parent {
            self.entries[p].mutants += 1;
        }
    }

    pub fn rare_features(&self) -> usize {
        self.rare_count
    }

    fn averages(&self) -> (f64, f64) {
        let n = self.entries.len().max(1) as f64;
        let steps: f64 = self.entries.iter().map(|e| e.steps as f64).sum::<f64>() / n;
        let feats: f64 = self
            .entries
            .iter()
            .map(|e| e.features.len() as f64)
            .sum::<f64>()
            / n;
        (steps.max(1.0), feats.max(1.0))
    }

    /// AFL's performance score, 100 = average.
    fn perf_score(&self, e: &Entry, avg_steps: f64, avg_feats: f64) -> f64 {
        let t = e.steps as f64;
        let mut s = if t * 0.1 > avg_steps {
            10.0
        } else if t * 0.25 > avg_steps {
            25.0
        } else if t * 0.5 > avg_steps {
            50.0
        } else if t * 0.75 > avg_steps {
            75.0
        } else if t * 4.0 < avg_steps {
            300.0
        } else if t * 3.0 < avg_steps {
            200.0
        } else if t * 2.0 < avg_steps {
            150.0
        } else {
            100.0
        };
        let f = e.features.len() as f64;
        if f * 0.3 > avg_feats {
            s *= 3.0;
        } else if f * 0.5 > avg_feats {
            s *= 2.0;
        } else if f * 0.75 > avg_feats {
            s *= 1.5;
        } else if f * 3.0 < avg_feats {
            s *= 0.25;
        } else if f * 2.0 < avg_feats {
            s *= 0.5;
        } else if f * 1.5 < avg_feats {
            s *= 0.75;
        }
        s * match e.depth {
            0..=3 => 1.0,
            4..=7 => 2.0,
            8..=13 => 3.0,
            14..=25 => 4.0,
            _ => 5.0,
        }
    }

    /// Entropic energy of one entry.
    pub fn entropy(&self, e: &Entry) -> f64 {
        if e.mutants == 0 {
            return 1e9; // never fuzzed: maximal energy, as in libFuzzer
        }
        let mut energy = 0.0;
        let mut sum = 0.0;
        for &(f, n) in &e.rare_hist {
            if self.feat_freq[f as usize] >= RARE_THRESHOLD {
                continue; // no longer rare
            }
            let inc = n as f64 + 1.0;
            energy -= inc * ln(inc);
            sum += inc;
        }
        let live = e
            .rare_hist
            .iter()
            .filter(|(f, _)| self.feat_freq[*f as usize] < RARE_THRESHOLD)
            .count();
        sum += self.rare_count.saturating_sub(live) as f64;
        if sum <= 0.0 {
            return 0.0;
        }
        energy / sum + ln(sum)
    }

    /// Picks the next entry and the number of havoc iterations to spend on it.
    pub fn next(&mut self, schedule: Schedule, rng: &mut Rng) -> (usize, u32) {
        let n = self.entries.len();
        let (avg_steps, avg_feats) = self.averages();
        let idx = match schedule {
            Schedule::Entropic => {
                let w: Vec<f64> = self
                    .entries
                    .iter()
                    .map(|e| self.entropy(e).max(0.0) + 1e-3)
                    .collect();
                let total: f64 = w.iter().sum();
                let mut x = rng.unit() * total;
                let mut pick = n - 1;
                for (i, wi) in w.iter().enumerate() {
                    if x < *wi {
                        pick = i;
                        break;
                    }
                    x -= wi;
                }
                pick
            }
            _ => {
                let i = self.cursor % n;
                self.cursor = (i + 1) % n;
                i
            }
        };
        let e = &self.entries[idx];
        let perf = self.perf_score(e, avg_steps, avg_feats);
        let iters = match schedule {
            Schedule::Explore => perf * 0.64,
            Schedule::Fast => {
                let f = *self.path_freq.get(&e.path).unwrap_or(&1) as f64;
                let s = e.picked.min(16);
                let factor = ((1u64 << s) as f64 / f).min(16.0);
                perf * 0.64 * factor
            }
            Schedule::Entropic => 32.0,
        };
        self.entries[idx].picked += 1;
        (idx, iters.clamp(8.0, 1024.0) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(features: Vec<Feature>) -> Entry {
        Entry {
            data: vec![0],
            features,
            path: 0,
            steps: 10,
            depth: 0,
            picked: 0,
            found_at: 0,
            i2s_done: false,
            rare_hist: Vec::new(),
            mutants: 0,
        }
    }

    #[test]
    fn entropy_prefers_entries_that_reach_diverse_rare_features() {
        let mut c = Corpus::default();
        c.entries.push(entry(vec![1]));
        c.entries.push(entry(vec![2]));
        for f in 10..20 {
            c.observe(f as u64, &[f], Some(0)); // entry 0's mutants hit 10 different rare features
        }
        for _ in 0..10 {
            c.observe(99, &[30], Some(1)); // entry 1's mutants hit the same one ten times
        }
        assert!(c.entropy(&c.entries[0]) > c.entropy(&c.entries[1]));
        assert_eq!(c.rare_features(), 11);
    }

    #[test]
    fn fast_gives_rare_paths_more_energy() {
        let mut c = Corpus::default();
        let mut a = entry(vec![1]);
        a.path = 1;
        a.picked = 4;
        let mut b = a.clone();
        b.path = 2;
        c.entries.push(a);
        c.entries.push(b);
        for _ in 0..1000 {
            c.observe(1, &[], None);
        }
        c.observe(2, &[], None);
        let mut r = Rng::new(0);
        let (i0, e0) = c.next(Schedule::Fast, &mut r);
        let (i1, e1) = c.next(Schedule::Fast, &mut r);
        assert_eq!((i0, i1), (0, 1));
        assert!(e1 > e0 * 4, "{e0} vs {e1}");
    }

    #[test]
    fn the_path_table_stops_growing_at_its_cap() {
        let mut c = Corpus::default();
        for path in 0..PATH_FREQ_CAP as u64 + 1000 {
            c.observe(path, &[], None);
        }
        assert_eq!(c.path_freq.len(), PATH_FREQ_CAP);
        // Known paths are still counted, late ones are simply not recorded.
        c.observe(7, &[], None);
        assert_eq!(c.path_freq[&7], 2);
        assert!(!c.path_freq.contains_key(&(PATH_FREQ_CAP as u64 + 5)));
    }
}
