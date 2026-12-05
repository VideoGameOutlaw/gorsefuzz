//! Havoc mutators, a dictionary of tokens learned from comparisons, and splicing.

use crate::rng::Rng;
use std::collections::HashSet;

pub const MAX_INPUT: usize = 4096;
const DICT_CAP: usize = 512;

const INTERESTING_8: [i8; 9] = [-128, -1, 0, 1, 16, 32, 64, 100, 127];
const INTERESTING_16: [i16; 10] = [-32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767];
const INTERESTING_32: [i32; 8] = [
    i32::MIN,
    -100_663_046,
    -32769,
    32768,
    65535,
    65536,
    100_663_045,
    i32::MAX,
];

/// Tokens learned from comparison operands, in insertion order.
#[derive(Default, Clone)]
pub struct Dict {
    pub tokens: Vec<Vec<u8>>,
    set: HashSet<Vec<u8>>,
}

impl Dict {
    pub fn add(&mut self, t: &[u8]) -> bool {
        if t.is_empty() || t.len() > 32 || self.tokens.len() >= DICT_CAP || self.set.contains(t) {
            return false;
        }
        // Tokens made of one repeated byte carry no information.
        if t.len() > 1 && t.iter().all(|&b| b == t[0]) {
            return false;
        }
        self.set.insert(t.to_vec());
        self.tokens.push(t.to_vec());
        true
    }
    pub fn len(&self) -> usize {
        self.tokens.len()
    }
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

fn block_len(rng: &mut Rng, limit: usize) -> usize {
    if limit <= 1 {
        return limit;
    }
    let cap = match rng.below(10) {
        0..=5 => 8,
        6..=8 => 32,
        _ => 256,
    };
    1 + rng.below(limit.min(cap))
}

fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    let n = bytes.len().min(data.len() - at);
    data[at..at + n].copy_from_slice(&bytes[..n]);
}

/// Applies one random mutation. Returns false if it could not apply.
pub fn mutate_once(rng: &mut Rng, data: &mut Vec<u8>, dict: Option<&Dict>) -> bool {
    let n = data.len();
    let ops = if dict.is_some_and(|d| !d.is_empty()) {
        16
    } else {
        14
    };
    match rng.below(ops) {
        0 => {
            if n == 0 {
                return false;
            }
            let bit = rng.below(n * 8);
            data[bit / 8] ^= 1 << (bit % 8);
        }
        1 => {
            if n == 0 {
                return false;
            }
            let i = rng.below(n);
            data[i] = INTERESTING_8[rng.below(INTERESTING_8.len())] as u8;
        }
        2 | 3 => {
            let w = if rng.below(2) == 0 { 2 } else { 4 };
            if n < w {
                return false;
            }
            let at = rng.below(n - w + 1);
            let v: i64 = if w == 2 {
                INTERESTING_16[rng.below(INTERESTING_16.len())] as i64
            } else {
                INTERESTING_32[rng.below(INTERESTING_32.len())] as i64
            };
            let le = v.to_le_bytes();
            let mut b = le[..w].to_vec();
            if rng.below(2) == 0 {
                b.reverse();
            }
            put(data, at, &b);
        }
        4 | 5 => {
            let w = [1, 2, 4][rng.below(3)];
            if n < w {
                return false;
            }
            let at = rng.below(n - w + 1);
            let delta = 1 + rng.below(35) as u32;
            let be = rng.below(2) == 0;
            let mut buf = [0u8; 4];
            buf[..w].copy_from_slice(&data[at..at + w]);
            if be {
                buf[..w].reverse();
            }
            let v = u32::from_le_bytes(buf);
            let v = if rng.below(2) == 0 {
                v.wrapping_add(delta)
            } else {
                v.wrapping_sub(delta)
            };
            let mut out = v.to_le_bytes();
            if be {
                out[..w].reverse();
            }
            data[at..at + w].copy_from_slice(&out[..w]);
        }
        6 => {
            if n == 0 {
                return false;
            }
            let i = rng.below(n);
            data[i] = rng.next_u64() as u8;
        }
        7 => {
            if n == 0 {
                return false;
            }
            let i = rng.below(n);
            data[i] ^= 0xff;
        }
        8 | 9 => {
            if n < 2 {
                return false;
            }
            let len = block_len(rng, n - 1);
            let at = rng.below(n - len + 1);
            data.drain(at..at + len);
        }
        10 | 11 => {
            if n >= MAX_INPUT {
                return false;
            }
            let len = block_len(rng, (MAX_INPUT - n).min(n.max(1)));
            let at = rng.below(n + 1);
            let block: Vec<u8> = if n > 0 && rng.below(4) != 0 {
                let from = rng.below(n - len.min(n) + 1);
                data[from..from + len.min(n)].to_vec()
            } else {
                vec![rng.next_u64() as u8; len]
            };
            data.splice(at..at, block);
        }
        12 | 13 => {
            if n < 2 {
                return false;
            }
            let len = block_len(rng, n - 1);
            let from = rng.below(n - len + 1);
            let to = rng.below(n - len + 1);
            data.copy_within(from..from + len, to);
        }
        14 => {
            let Some(d) = dict else { return false };
            let t = &d.tokens[rng.below(d.len())];
            if t.len() > n {
                return false;
            }
            let at = rng.below(n - t.len() + 1);
            data[at..at + t.len()].copy_from_slice(t);
        }
        _ => {
            let Some(d) = dict else { return false };
            let t = &d.tokens[rng.below(d.len())];
            if n + t.len() > MAX_INPUT {
                return false;
            }
            let at = rng.below(n + 1);
            data.splice(at..at, t.iter().copied());
        }
    }
    true
}

/// AFL havoc: a stack of 1 to 16 random mutations.
pub fn havoc(rng: &mut Rng, data: &mut Vec<u8>, dict: Option<&Dict>) {
    let stack = 1 << (1 + rng.below(4));
    let mut done = 0;
    let mut tries = 0;
    while done < stack && tries < stack * 4 {
        tries += 1;
        if mutate_once(rng, data, dict) {
            done += 1;
        }
    }
    if data.is_empty() {
        data.push(rng.next_u64() as u8);
    }
    data.truncate(MAX_INPUT);
}

/// Picks a splice partner different from `cur` among `n` entries.
pub fn splice_partner(rng: &mut Rng, cur: usize, n: usize) -> Option<usize> {
    if n < 2 {
        return None;
    }
    let mut j = rng.below(n - 1);
    if j >= cur {
        j += 1;
    }
    Some(j)
}

/// Joins a head of `a` with a tail of `b` at a point where they differ.
pub fn splice(rng: &mut Rng, a: &[u8], b: &[u8]) -> Vec<u8> {
    let first = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(0);
    let cut_a = first + rng.below(a.len().saturating_sub(first) + 1);
    let cut_b = rng.below(b.len() + 1).max(cut_a.min(b.len()));
    let mut out = a[..cut_a].to_vec();
    out.extend_from_slice(&b[cut_b..]);
    if out.is_empty() {
        out.extend_from_slice(b);
    }
    out.truncate(MAX_INPUT);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn havoc_is_deterministic_per_seed() {
        let base: Vec<u8> = (0..40).collect();
        let d = {
            let mut d = Dict::default();
            d.add(b"TOKEN");
            d
        };
        let run = |seed| {
            let mut r = Rng::new(seed);
            let mut v = base.clone();
            for _ in 0..50 {
                havoc(&mut r, &mut v, Some(&d));
            }
            v
        };
        assert_eq!(run(3), run(3));
        assert_ne!(run(3), run(4));
    }

    #[test]
    fn havoc_respects_bounds() {
        let mut r = Rng::new(11);
        for start in [0usize, 1, 2, 7, MAX_INPUT] {
            let mut v = vec![0x41; start];
            for _ in 0..2000 {
                havoc(&mut r, &mut v, None);
                assert!(!v.is_empty() && v.len() <= MAX_INPUT);
            }
        }
    }

    #[test]
    fn splice_partner_is_never_self() {
        for seed in 0..200 {
            let mut r = Rng::new(seed);
            for n in 2..6 {
                for cur in 0..n {
                    let j = splice_partner(&mut r, cur, n).unwrap();
                    assert!(j < n && j != cur, "seed {seed} n {n} cur {cur} got {j}");
                }
            }
        }
        assert_eq!(splice_partner(&mut Rng::new(0), 0, 1), None);
    }

    #[test]
    fn splice_mixes_both_parents() {
        let a = vec![0u8; 32];
        let b = vec![0xffu8; 32];
        let mut both = 0;
        for seed in 0..100 {
            let s = splice(&mut Rng::new(seed), &a, &b);
            if s.contains(&0) && s.contains(&0xff) {
                both += 1;
            }
            assert!(s.iter().all(|&x| x == 0 || x == 0xff));
        }
        assert!(
            both > 50,
            "only {both} of 100 splices took from both parents"
        );
    }

    #[test]
    fn dict_rejects_duplicates_and_uniform_tokens() {
        let mut d = Dict::default();
        assert!(d.add(b"IHDR"));
        assert!(!d.add(b"IHDR"));
        assert!(!d.add(&[0, 0, 0, 0]));
        assert_eq!(d.len(), 1);
    }
}
