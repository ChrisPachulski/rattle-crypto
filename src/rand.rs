//! Random values from the operating system, with the names of the `rand` crate.
//!
//! All of it is read from `/dev/urandom`; there is no generator of our own.

use std::fs::File;
use std::io::{self, Read};

/// Fills `bytes` from the system's random source.
pub fn try_fill(bytes: &mut [u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let mut source = File::open("/dev/urandom")?;
    source.read_exact(bytes)
}

/// As `try_fill`, but panics if there is no random source: nothing that needs
/// one may go on without it.
pub fn fill(bytes: &mut [u8]) {
    try_fill(bytes).expect("reading /dev/urandom");
}

/// A type with uniformly random values.
pub trait Random: Sized {
    fn random<R: Rng>(rng: &mut R) -> Self;
}

impl<const N: usize> Random for [u8; N] {
    fn random<R: Rng>(rng: &mut R) -> [u8; N] {
        let mut bytes = [0u8; N];
        rng.fill_bytes(&mut bytes);
        bytes
    }
}

macro_rules! random_integers {
    ($($int:ident: $bytes:expr),*) => {$(
        impl Random for $int {
            fn random<R: Rng>(rng: &mut R) -> $int {
                let mut bytes = [0u8; $bytes];
                rng.fill_bytes(&mut bytes);
                $int::from_le_bytes(bytes)
            }
        }
    )*};
}

random_integers!(u8: 1, u16: 2, u32: 4, u64: 8, u128: 16);

/// One random value, such as `random::<[u8; 32]>()`.
pub fn random<T: Random>() -> T {
    T::random(&mut SystemRng)
}

/// A source of random bytes.
pub trait Rng {
    fn fill_bytes(&mut self, bytes: &mut [u8]);
}

/// Reads the system's source on each call.
struct SystemRng;

impl Rng for SystemRng {
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        fill(bytes);
    }
}

/// Reads the system's source 512 bytes at a time.
pub struct ThreadRng {
    buffer: [u8; 512],
    used: usize,
}

/// A generator for many small draws, such as a shuffle.
pub fn rng() -> ThreadRng {
    ThreadRng {
        buffer: [0u8; 512],
        used: 512,
    }
}

impl Rng for ThreadRng {
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for b in bytes.iter_mut() {
            if self.used == self.buffer.len() {
                fill(&mut self.buffer);
                self.used = 0;
            }
            *b = self.buffer[self.used];
            self.used += 1;
        }
    }
}

/// A number below `bound`, each as likely as the next.
fn below<R: Rng>(rng: &mut R, bound: u64) -> u64 {
    // Refuse the few values past the last whole multiple of `bound`.
    let excess = (u64::MAX % bound + 1) % bound;
    loop {
        let value = u64::random(rng);
        if value <= u64::MAX - excess {
            return value % bound;
        }
    }
}

pub mod seq {
    use super::{Rng, below};

    pub trait SliceRandom {
        /// Puts the elements in a random order, each order as likely as the next.
        fn shuffle<R: Rng>(&mut self, rng: &mut R);
    }

    impl<T> SliceRandom for [T] {
        fn shuffle<R: Rng>(&mut self, rng: &mut R) {
            for last in (1..self.len()).rev() {
                let other = below(rng, last as u64 + 1) as usize;
                self.swap(last, other);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::seq::SliceRandom;
    use super::*;

    #[test]
    fn values_differ() {
        assert_ne!(random::<[u8; 32]>(), random::<[u8; 32]>());
        assert_ne!(random::<u128>(), random::<u128>());
        assert_ne!(random::<u64>(), random::<u64>());
        let bytes: Vec<u8> = (0..4096).map(|_| random::<u8>()).collect();
        let kinds = (0..=255u8).filter(|b| bytes.contains(b)).count();
        assert_eq!(kinds, 256);
    }

    #[test]
    fn a_shuffle_keeps_the_elements() {
        let mut items: Vec<u32> = (0..1000).collect();
        items.shuffle(&mut rng());
        assert!(!items.is_sorted());
        items.sort();
        assert_eq!(items, (0..1000).collect::<Vec<u32>>());
        let mut none: Vec<u32> = Vec::new();
        none.shuffle(&mut rng());
    }

    /// SplitMix64, to make the statistics repeat.
    struct Fixed(u64);

    impl Rng for Fixed {
        fn fill_bytes(&mut self, bytes: &mut [u8]) {
            for chunk in bytes.chunks_mut(8) {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes()[..chunk.len()]);
            }
        }
    }

    #[test]
    fn every_order_is_as_likely() {
        let mut rng = Fixed(1);
        let mut counts = [0u32; 256];
        for _ in 0..24_000 {
            let mut items = [0u8, 1, 2, 3];
            items.shuffle(&mut rng);
            let code = items
                .iter()
                .fold(0usize, |code, &i| code * 4 + usize::from(i));
            counts[code] += 1;
        }
        let seen: Vec<u32> = counts.iter().copied().filter(|&n| n > 0).collect();
        assert_eq!(seen.len(), 24);
        // Chi-squared with 23 degrees of freedom: 49.7 is one in a thousand.
        let chi: f64 = seen
            .iter()
            .map(|&n| (f64::from(n) - 1000.0).powi(2) / 1000.0)
            .sum();
        assert!(chi < 49.7, "{chi}");
    }

    #[test]
    fn below_refuses_the_uneven_end() {
        struct Script(Vec<u64>);
        impl Rng for Script {
            fn fill_bytes(&mut self, bytes: &mut [u8]) {
                bytes.copy_from_slice(&self.0.remove(0).to_le_bytes());
            }
        }
        // 2^64 = 1 mod 3, so only the top value is refused.
        assert_eq!(below(&mut Script(vec![u64::MAX, 7]), 3), 1);
        assert_eq!(below(&mut Script(vec![u64::MAX - 1]), 3), 2);
        assert_eq!(below(&mut Script(vec![u64::MAX]), 4), 3);
        assert_eq!(below(&mut Script(vec![u64::MAX]), 1), 0);
    }
}
