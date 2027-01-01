//! Powers modulo a large odd number, by Montgomery multiplication.
//!
//! Numbers are `u64` limbs, the lowest first. How long anything here takes
//! depends on the values, so it is only for public ones.

/// An odd modulus and what multiplying by it needs. Numbers modulo it have as
/// many limbs as it has, and R is 2^64 to that power.
pub(crate) struct Modulus {
    limbs: Vec<u64>,
    /// -1 / modulus, modulo 2^64.
    inverse: u64,
    /// R * R, modulo the modulus.
    r_squared: Vec<u64>,
}

/// The limbs of a big-endian number.
pub(crate) fn from_bytes(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = vec![0u64; bytes.len().div_ceil(8)];
    for (i, byte) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= u64::from(*byte) << (i % 8 * 8);
    }
    limbs
}

/// The low `len` bytes of a number, big-endian.
pub(crate) fn to_bytes(limbs: &[u64], len: usize) -> Vec<u8> {
    (0..len)
        .rev()
        .map(|i| (limbs[i / 8] >> (i % 8 * 8)) as u8)
        .collect()
}

/// Compares two numbers of as many limbs.
pub(crate) fn is_less(left: &[u64], right: &[u64]) -> bool {
    for (l, r) in left.iter().zip(right.iter()).rev() {
        if *l != *r {
            return *l < *r;
        }
    }
    false
}

/// `number - amount`, modulo R.
fn subtract(number: &mut [u64], amount: &[u64]) {
    let mut borrow = false;
    for (limb, other) in number.iter_mut().zip(amount.iter()) {
        let (difference, first) = limb.overflowing_sub(*other);
        let (difference, second) = difference.overflowing_sub(u64::from(borrow));
        *limb = difference;
        borrow = first || second;
    }
}

impl Modulus {
    /// `limbs` is odd, and its last limb isn't zero.
    pub(crate) fn new(limbs: Vec<u64>) -> Modulus {
        // Newton's method doubles the correct bits, from three.
        let low = limbs[0];
        let mut inverse = low;
        for _ in 0..5 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(low.wrapping_mul(inverse)));
        }

        let len = limbs.len();
        let mut modulus = Modulus {
            limbs,
            inverse: inverse.wrapping_neg(),
            r_squared: Vec::new(),
        };
        // The power of two just below the modulus, doubled until it is R.
        let spare = modulus.limbs[len - 1].leading_zeros();
        let mut power = vec![0u64; len];
        power[len - 1] = 1u64 << (63 - spare);
        for _ in 0..=spare {
            modulus.double(&mut power);
        }
        // Then until it is R * 2^len, which six squarings make R * 2^(64 len).
        for _ in 0..len {
            modulus.double(&mut power);
        }
        for _ in 0..6 {
            power = modulus.multiply(power.as_slice(), power.as_slice());
        }
        modulus.r_squared = power;
        modulus
    }

    pub(crate) fn limbs(&self) -> &[u64] {
        self.limbs.as_slice()
    }

    fn double(&self, number: &mut [u64]) {
        let mut carry: u64 = 0;
        for limb in number.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        self.reduce(number, carry);
    }

    /// Reduces `number + top * R`, which is below twice the modulus.
    fn reduce(&self, number: &mut [u64], top: u64) {
        if top != 0 || !is_less(number, self.limbs.as_slice()) {
            subtract(number, self.limbs.as_slice());
        }
    }

    /// `left * right / R`, modulo the modulus.
    fn multiply(&self, left: &[u64], right: &[u64]) -> Vec<u64> {
        let len = self.limbs.len();
        let Some((modulus_0, modulus)) = self.limbs.split_first() else {
            return Vec::new();
        };
        let Some((right_0, right)) = right.split_first() else {
            return Vec::new();
        };
        let mut sum = vec![0u64; len];
        let mut top: u64 = 0;
        for &l in left {
            let Some((lowest, rest)) = sum.split_first_mut() else {
                break;
            };
            // Add l * right, and the multiple of the modulus that makes the
            // lowest limb zero. No step can overflow:
            // (2^64 - 1)^2 + 2 * (2^64 - 1) = 2^128 - 1.
            let first = u128::from(*lowest) + u128::from(l) * u128::from(*right_0);
            let multiple = (first as u64).wrapping_mul(self.inverse);
            let zero = u128::from(first as u64) + u128::from(multiple) * u128::from(*modulus_0);
            let mut carry = (first >> 64) as u64;
            let mut carry_of_multiple = (zero >> 64) as u64;
            // Each limb is written one place lower than it was read.
            let mut below = lowest;
            for ((limb, r), n) in rest.iter_mut().zip(right.iter()).zip(modulus.iter()) {
                let product =
                    u128::from(*limb) + u128::from(l) * u128::from(*r) + u128::from(carry);
                carry = (product >> 64) as u64;
                let total = u128::from(product as u64)
                    + u128::from(multiple) * u128::from(*n)
                    + u128::from(carry_of_multiple);
                carry_of_multiple = (total >> 64) as u64;
                *below = total as u64;
                below = limb;
            }
            let last = u128::from(top) + u128::from(carry) + u128::from(carry_of_multiple);
            *below = last as u64;
            top = (last >> 64) as u64;
        }
        self.reduce(sum.as_mut_slice(), top);
        sum
    }

    /// `base` to a big-endian `exponent`, which is odd and above one. `base`
    /// is below the modulus.
    pub(crate) fn power(&self, base: &[u64], exponent: &[u8]) -> Vec<u64> {
        let bit = |i: usize| -> bool { (exponent[exponent.len() - 1 - i / 8] >> (i % 8)) & 1 == 1 };
        let mut highest = exponent.len() * 8 - 1;
        while !bit(highest) {
            highest -= 1;
        }
        let scaled = self.multiply(base, self.r_squared.as_slice());
        let mut result = scaled.clone();
        for i in (1..highest).rev() {
            result = self.multiply(result.as_slice(), result.as_slice());
            if bit(i) {
                result = self.multiply(result.as_slice(), scaled.as_slice());
            }
        }
        // The lowest bit is one, and its plain factor also takes R away.
        let result = self.multiply(result.as_slice(), result.as_slice());
        self.multiply(result.as_slice(), base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_powers() {
        // Every odd modulus and base up to 63, in one limb and with a high one.
        for n in (3..64u64).step_by(2) {
            let modulus = Modulus::new(vec![n]);
            for base in 0..n {
                for exponent in [3u8, 5, 7, 17, 255] {
                    let mut want = 1;
                    for _ in 0..exponent {
                        want = want * base % n;
                    }
                    assert_eq!(modulus.power(&[base], &[exponent]), vec![want]);
                }
            }
        }
    }

    /// Fermat: base^(p - 1) = 1, so base^p = base.
    #[test]
    fn mersenne_primes() {
        for bits in [127usize, 521, 607, 1279] {
            let mut p = vec![0xffu8; bits.div_ceil(8)];
            p[0] >>= p.len() * 8 - bits;
            let modulus = Modulus::new(from_bytes(p.as_slice()));
            let mut base = vec![0u64; modulus.limbs().len()];
            for (i, limb) in base.iter_mut().enumerate() {
                *limb = 0x9e37_79b9_7f4a_7c15u64.rotate_left(i as u32 * 7) >> 1;
            }
            let last = base.len() - 1;
            base[last] = 1;
            assert_eq!(modulus.power(base.as_slice(), p.as_slice()), base);
        }
    }

    #[test]
    fn bytes_and_order() {
        let bytes: Vec<u8> = (1..=19u8).collect();
        let limbs = from_bytes(bytes.as_slice());
        assert_eq!(
            limbs,
            vec![0x0c0d_0e0f_1011_1213, 0x0405_0607_0809_0a0b, 0x01_0203]
        );
        assert_eq!(to_bytes(limbs.as_slice(), 19), bytes);
        assert_eq!(to_bytes(limbs.as_slice(), 21)[..3], [0, 0, 1]);
        assert!(is_less(&[9, 1], &[0, 2]));
        assert!(!is_less(&[1, 2], &[1, 2]));
        assert!(is_less(&[1, 2], &[2, 2]));
    }
}
