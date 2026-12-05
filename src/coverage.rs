//! AFL-style coverage map: hashed edge counters, hit-count buckets, a
//! "virgin" map of buckets never seen, and feature extraction.

pub const MAP_SIZE: usize = 1 << 14;
pub const MAP_MASK: u32 = (MAP_SIZE - 1) as u32;

/// Maps a raw 8-bit hit count to its AFL bucket bit.
pub const fn bucket(n: u8) -> u8 {
    match n {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

const BUCKETS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = bucket(i as u8);
        i += 1;
    }
    t
};

/// A feature is one (edge, bucket) pair: `edge * 8 + bucket_bit_index`.
pub type Feature = u32;

/// Replaces counts with their buckets in place and appends the features of
/// the run to `features`. Returns a hash of the classified map, the "path id"
/// used by the FAST schedule.
pub fn classify(map: &mut [u8], features: &mut Vec<Feature>) -> u64 {
    features.clear();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (w, chunk) in map.chunks_exact_mut(8).enumerate() {
        let word = u64::from_ne_bytes((&*chunk).try_into().unwrap_or([0; 8]));
        if word == 0 {
            continue;
        }
        for (k, c) in chunk.iter_mut().enumerate() {
            if *c != 0 {
                let b = BUCKETS[*c as usize];
                *c = b;
                let edge = (w * 8 + k) as u32;
                features.push(edge * 8 + b.trailing_zeros());
                h = (h ^ (edge as u64 * 256 + b as u64)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h
}

/// The set of buckets ever observed per edge.
#[derive(Clone)]
pub struct Virgin {
    seen: Vec<u8>,
}

impl Default for Virgin {
    fn default() -> Self {
        Virgin {
            seen: vec![0; MAP_SIZE],
        }
    }
}

impl Virgin {
    /// Merges the features of one run; true if any of them is new.
    pub fn merge(&mut self, features: &[Feature]) -> bool {
        let mut new = false;
        for &f in features {
            let (e, bit) = ((f / 8) as usize, 1u8 << (f % 8));
            if self.seen[e] & bit == 0 {
                self.seen[e] |= bit;
                new = true;
            }
        }
        new
    }

    pub fn would_be_new(&self, features: &[Feature]) -> bool {
        features
            .iter()
            .any(|&f| self.seen[(f / 8) as usize] & (1 << (f % 8)) == 0)
    }

    pub fn count_features(&self) -> usize {
        self.seen.iter().map(|b| b.count_ones() as usize).sum()
    }

    pub fn count_edges(&self) -> usize {
        self.seen.iter().filter(|&&b| b != 0).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_table_matches_afl() {
        let expect = [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 4),
            (4, 8),
            (7, 8),
            (8, 16),
            (15, 16),
            (16, 32),
            (31, 32),
            (32, 64),
            (127, 64),
            (128, 128),
            (255, 128),
        ];
        for (n, b) in expect {
            assert_eq!(bucket(n), b, "count {n}");
        }
    }

    #[test]
    fn classify_extracts_features_and_virgin_detects_novelty() {
        let mut map = vec![0u8; MAP_SIZE];
        map[10] = 1;
        map[100] = 5;
        let mut f = Vec::new();
        classify(&mut map, &mut f);
        assert_eq!(f, vec![80, 803]);
        assert_eq!(map[100], 8);
        let mut v = Virgin::default();
        assert!(v.merge(&f));
        assert!(!v.merge(&f));
        assert_eq!(v.count_edges(), 2);
        // Same edge, higher bucket: new.
        assert!(v.would_be_new(&[100 * 8 + 4]));
    }
}
