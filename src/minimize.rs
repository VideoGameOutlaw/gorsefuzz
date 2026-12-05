//! Test-case minimization (tmin) and corpus minimization (cmin).

use crate::coverage::Feature;
use std::collections::{HashMap, HashSet};

/// Delta debugging (ddmin). The chunk size shrinks to one byte, and the loop
/// only stops after a pass at that size removed nothing, so the result is
/// 1-minimal: removing any one byte loses the crash.
/// `still_crashes` is the oracle; returns the result and the oracle call count.
pub fn tmin(input: &[u8], mut still_crashes: impl FnMut(&[u8]) -> bool) -> (Vec<u8>, u64) {
    let mut calls = 0u64;
    let mut check = |c: &[u8]| {
        calls += 1;
        still_crashes(c)
    };
    let mut data = input.to_vec();
    let mut n = 2usize;
    while data.len() >= 2 {
        let chunk = data.len().div_ceil(n);
        let mut reduced = false;
        let mut start = 0;
        while start < data.len() {
            let end = (start + chunk).min(data.len());
            let mut cand = data[..start].to_vec();
            cand.extend_from_slice(&data[end..]);
            if !cand.is_empty() && check(&cand) {
                data = cand;
                reduced = true;
            } else {
                start = end;
            }
        }
        if reduced {
            n = n.saturating_sub(1).max(2);
        } else if chunk <= 1 {
            break;
        } else {
            n = (n * 2).min(data.len());
        }
    }
    (data, calls)
}

/// Greedy set cover in the style of afl-cmin: for every feature keep the
/// smallest input that has it, unless an input kept earlier already covers it.
/// Returns the indices of the kept entries, sorted.
pub fn cmin(entries: &[(usize, Vec<Feature>)]) -> Vec<usize> {
    let mut best: HashMap<Feature, usize> = HashMap::new();
    for (i, (size, feats)) in entries.iter().enumerate() {
        for &f in feats {
            let e = best.entry(f).or_insert(i);
            if entries[*e].0 > *size {
                *e = i;
            }
        }
    }
    let mut all: Vec<Feature> = best.keys().copied().collect();
    all.sort_unstable();
    let mut covered: HashSet<Feature> = HashSet::new();
    let mut keep = Vec::new();
    for f in all {
        if covered.contains(&f) {
            continue;
        }
        let i = best[&f];
        keep.push(i);
        covered.extend(entries[i].1.iter().copied());
    }
    keep.sort_unstable();
    keep.dedup();
    keep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmin_finds_the_needed_bytes() {
        // Crashes when the input contains 'B' somewhere after an 'A'.
        let oracle = |d: &[u8]| {
            d.iter()
                .position(|&b| b == b'A')
                .is_some_and(|i| d[i..].contains(&b'B'))
        };
        let input = b"xxxxAyyyyyyyyyyyyyyyyyyBzzzz";
        let (out, calls) = tmin(input, oracle);
        assert_eq!(out, b"AB");
        assert!(calls > 0);
    }

    #[test]
    fn cmin_keeps_union_and_prefers_small() {
        let entries = vec![
            (10, vec![1, 2, 3]),
            (2, vec![1]),
            (3, vec![2, 3]),
            (50, vec![1, 2, 3, 4]),
        ];
        let keep = cmin(&entries);
        let union: HashSet<Feature> = keep.iter().flat_map(|&i| entries[i].1.clone()).collect();
        assert_eq!(union, [1, 2, 3, 4].into_iter().collect());
        assert_eq!(keep, vec![1, 2, 3]);
    }
}
