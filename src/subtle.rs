//! Constant-time comparison, with the names of the `subtle` crate.

use std::hint::black_box;
use std::ops::{BitAnd, BitOr, Not};

use rattle_crypto_core::ct;

/// A bool that is computed without branches: 0 or 1.
#[derive(Debug, Clone, Copy)]
pub struct Choice(u8);

impl Choice {
    pub fn unwrap_u8(&self) -> u8 {
        self.0
    }
}

impl From<Choice> for bool {
    fn from(choice: Choice) -> bool {
        choice.0 != 0
    }
}

/// `value` has to be 0 or 1.
impl From<u8> for Choice {
    fn from(value: u8) -> Choice {
        Choice(black_box(value & 1))
    }
}

impl BitAnd for Choice {
    type Output = Choice;

    fn bitand(self, other: Choice) -> Choice {
        Choice(self.0 & other.0)
    }
}

impl BitOr for Choice {
    type Output = Choice;

    fn bitor(self, other: Choice) -> Choice {
        Choice(self.0 | other.0)
    }
}

impl Not for Choice {
    type Output = Choice;

    fn not(self) -> Choice {
        Choice(self.0 ^ 1)
    }
}

pub trait ConstantTimeEq {
    fn ct_eq(&self, other: &Self) -> Choice;
}

/// Slices of different lengths are unequal at once: only the length leaks.
impl ConstantTimeEq for [u8] {
    fn ct_eq(&self, other: &[u8]) -> Choice {
        equal(self, other)
    }
}

/// `proved/ct` compares, and reads every byte.
pub(crate) fn equal(left: &[u8], right: &[u8]) -> Choice {
    Choice(black_box(ct::eq(left, right)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_every_byte() {
        let a = [7u8; 40];
        assert!(bool::from(a.as_slice().ct_eq(a.as_slice())));
        for at in 0..40usize {
            for bit in 0..8u32 {
                let mut b = a;
                b[at] ^= 1u8 << bit;
                assert!(!bool::from(a.as_slice().ct_eq(b.as_slice())));
            }
        }
    }

    #[test]
    fn length_and_empty() {
        let empty: &[u8] = &[];
        assert!(bool::from(empty.ct_eq(empty)));
        assert!(!bool::from(b"ab".as_slice().ct_eq(b"abc".as_slice())));
    }

    #[test]
    fn choices_combine() {
        let (no, yes) = (Choice::from(0u8), Choice::from(1u8));
        assert_eq!((yes & no).unwrap_u8(), 0);
        assert_eq!((yes | no).unwrap_u8(), 1);
        assert_eq!((!no).unwrap_u8(), 1);
        assert_eq!((!yes).unwrap_u8(), 0);
    }
}
