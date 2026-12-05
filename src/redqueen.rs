//! Input-to-state correspondence (RedQueen): comparison operands that also
//! appear verbatim in the input are patched to the value they were compared
//! against. Also learns dictionary tokens from the same operands.

use crate::lang::parser::BinOp;
use crate::lang::vm::{CmpEntry, CmpVal};
use crate::mutate::{Dict, MAX_INPUT};
use std::collections::HashSet;

const MAX_HITS_PER_PATTERN: usize = 8;

fn fits(v: i64, w: usize) -> bool {
    w == 8 || (v >= 0 && (v as u64) < (1u64 << (8 * w)))
}

fn encode(v: i64, w: usize, be: bool) -> Vec<u8> {
    let mut b = v.to_le_bytes()[..w].to_vec();
    if be {
        b.reverse();
    }
    b
}

/// Offsets where `pat` occurs in `data`, at most `max` of them.
pub fn find_all(data: &[u8], pat: &[u8], max: usize) -> Vec<usize> {
    if pat.is_empty() || pat.len() > data.len() {
        return Vec::new();
    }
    data.windows(pat.len())
        .enumerate()
        .filter(|(_, w)| *w == pat)
        .map(|(i, _)| i)
        .take(max)
        .collect()
}

/// Every (pattern, replacement) byte pair one comparison suggests.
pub fn patterns(e: &CmpEntry) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    match (e.a, e.b) {
        (CmpVal::Int(a), CmpVal::Int(b)) => {
            if a == b {
                return out;
            }
            let mut targets = vec![b];
            let mut targets_rev = vec![a];
            if !matches!(e.op, BinOp::Eq | BinOp::Ne) {
                targets.extend([b.wrapping_add(1), b.wrapping_sub(1)]);
                targets_rev.extend([a.wrapping_add(1), a.wrapping_sub(1)]);
            }
            for (pat, reps) in [(a, &targets), (b, &targets_rev)] {
                for w in [1usize, 2, 4, 8] {
                    if !fits(pat, w) || (w == 1 && pat == 0) {
                        continue;
                    }
                    for &rep in reps.iter() {
                        if !fits(rep, w) {
                            continue;
                        }
                        for be in [false, true] {
                            if w == 1 && be {
                                continue;
                            }
                            out.push((encode(pat, w, be), encode(rep, w, be)));
                        }
                    }
                }
            }
        }
        (CmpVal::Bytes(a, la), CmpVal::Bytes(b, lb)) => {
            let (a, b) = (&a[..la as usize], &b[..lb as usize]);
            if a != b {
                out.push((a.to_vec(), b.to_vec()));
                out.push((b.to_vec(), a.to_vec()));
            }
        }
        _ => {}
    }
    out
}

/// Builds input-to-state candidates for `input` from a CmpLog trace.
pub fn candidates(input: &[u8], log: &[CmpEntry], max: usize) -> Vec<Vec<u8>> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut out = Vec::new();
    let mut sites_done: HashSet<(u32, CmpValKey, CmpValKey)> = HashSet::new();
    for e in log {
        if !sites_done.insert((e.site, key(&e.a), key(&e.b))) {
            continue;
        }
        for (pattern, replacement) in patterns(e) {
            for at in find_all(input, &pattern, MAX_HITS_PER_PATTERN) {
                let mut cand = input[..at].to_vec();
                cand.extend_from_slice(&replacement);
                cand.extend_from_slice(&input[at + pattern.len()..]);
                if cand.len() <= MAX_INPUT && cand != input && seen.insert(cand.clone()) {
                    out.push(cand);
                    if out.len() >= max {
                        return out;
                    }
                }
            }
        }
    }
    out
}

type CmpValKey = (i64, [u8; 32], u8);

fn key(v: &CmpVal) -> CmpValKey {
    match *v {
        CmpVal::Int(i) => (i, [0; 32], 255),
        CmpVal::Bytes(b, l) => (0, b, l),
    }
}

/// Tokens one comparison site may add to the dictionary. A site that compares
/// against constants needs one or two; a site that keeps producing new values
/// (a checksum, a length) would otherwise fill the dictionary with noise.
pub const TOKENS_PER_SITE: u8 = 8;

/// Adds the operands of a trace to the dictionary. Small integers are skipped:
/// havoc's interesting values already cover them. `site_tokens` counts what
/// each comparison site has added so far and is grown as needed.
pub fn learn_tokens(dict: &mut Dict, log: &[CmpEntry], site_tokens: &mut Vec<u8>) {
    for e in log {
        let site = e.site as usize;
        if site_tokens.len() <= site {
            site_tokens.resize(site + 1, 0);
        }
        for v in [e.a, e.b] {
            if site_tokens[site] >= TOKENS_PER_SITE {
                break;
            }
            let before = dict.len();
            match v {
                CmpVal::Int(i) => {
                    if !(256..=u32::MAX as i64).contains(&i) {
                        continue;
                    }
                    let w = if i < 65536 { 2 } else { 4 };
                    dict.add(&encode(i, w, false));
                    dict.add(&encode(i, w, true));
                }
                CmpVal::Bytes(b, l) => {
                    if l >= 2 {
                        dict.add(&b[..l as usize]);
                    }
                }
            }
            site_tokens[site] += (dict.len() - before) as u8;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int_cmp(a: i64, b: i64) -> CmpEntry {
        CmpEntry {
            site: 0,
            op: BinOp::Eq,
            a: CmpVal::Int(a),
            b: CmpVal::Int(b),
        }
    }

    #[test]
    fn replaces_the_input_side_with_the_other_operand() {
        // The program compared u32le(input, 2) == 0xDEADBEEF.
        let input = b"..ABCD..".to_vec();
        let a = u32::from_le_bytes(*b"ABCD") as i64;
        let c = candidates(&input, &[int_cmp(a, 0xDEAD_BEEF)], 100);
        let want = [
            b"..".to_vec(),
            0xDEAD_BEEFu32.to_le_bytes().to_vec(),
            b"..".to_vec(),
        ]
        .concat();
        assert!(c.contains(&want), "{c:?}");
    }

    #[test]
    fn big_endian_operands_are_found() {
        let input = b"xx\x12\x34yy".to_vec();
        let c = candidates(&input, &[int_cmp(0x1234, 0x5678)], 100);
        assert!(c.contains(&b"xx\x56\x78yy".to_vec()));
    }

    #[test]
    fn learns_tokens_from_byte_comparisons() {
        let mut d = Dict::default();
        let mut buf = [0u8; 32];
        buf[..4].copy_from_slice(b"true");
        let e = CmpEntry {
            site: 1,
            op: BinOp::Eq,
            a: CmpVal::Bytes([0; 32], 4),
            b: CmpVal::Bytes(buf, 4),
        };
        learn_tokens(&mut d, &[e], &mut Vec::new());
        assert!(d.tokens.contains(&b"true".to_vec()));
    }

    #[test]
    fn a_site_with_ever_new_operands_cannot_flood_the_dictionary() {
        let mut d = Dict::default();
        let mut counts = Vec::new();
        // Site 3 behaves like a checksum check: new values on every run.
        let noisy: Vec<CmpEntry> = (0..100)
            .map(|i| CmpEntry {
                site: 3,
                op: BinOp::Eq,
                a: CmpVal::Int(0x1000_0000 + i * 7919),
                b: CmpVal::Int(0x2000_0000 + i * 104_729),
            })
            .collect();
        learn_tokens(&mut d, &noisy, &mut counts);
        assert!(
            d.len() <= TOKENS_PER_SITE as usize + 1,
            "{} tokens",
            d.len()
        );
        // Another site can still add its constant afterwards.
        learn_tokens(&mut d, &[int_cmp(0x4141_4242, 0x6B6E_6F47)], &mut counts);
        assert!(d.tokens.contains(&0x6B6E_6F47u32.to_le_bytes().to_vec()));
    }
}
