// Made by tools/make_twin.py from proved/rsa/src/montgomery.rt: change that file, not this one.
//! Powers modulo a large odd number, by Montgomery multiplication.
//!
//! The modulus has n limbs, and R is 2^64 to that power. How long anything here takes depends on
//! the values, so it is only for public ones.

use crate::rsa::limbs;

/// -1 / low, modulo 2^64. Newton's method doubles the correct bits, from one.
fn negated_inverse(low: u64) -> u64
{
    let mut x: u64 = 1;
    'steps: for i in 0u32..6u32 {
        x = x.wrapping_mul(low.wrapping_mul(x).wrapping_add(2));
    }
    x
}

/// Takes the modulus off `number + top * R` if it fits, which leaves less than the modulus.
fn reduce(number: &mut [u64], top: u64, modulus: &[u64])
{
    if top != 0 || !limbs::is_less(number, modulus) {
        limbs::subtract(number, modulus);
    }
}

/// Twice `number`.
fn double(number: &mut [u64], modulus: &[u64])
{
    let mut carry: u64 = 0;
    'limbs: for i in 0..number.len() {
        let limb: u64 = number[i];
        number[i] = limb.wrapping_add(limb).wrapping_add(carry);
        carry = limb / 0x8000_0000_0000_0000;
    }
    reduce(number, carry, modulus);
}

/// Adds `left * right + multiple * modulus` to `sum + top * R`, and divides by 2^64, which has to
/// leave no remainder. Gives what is above R.
fn row(sum: &mut [u64], top: u64, left: u64, right: &[u64], multiple: u64, modulus: &[u64]) -> u64
{
    let len: usize = sum.len();
    // No step can overflow: (2^64 - 1)^2 + 2 * (2^64 - 1) = 2^128 - 1.
    let first: u128 = sum[0] as u128 + (left as u128) * (right[0] as u128);
    let zero: u128 = (first % WORD) + (multiple as u128) * (modulus[0] as u128);
    let mut carry: u64 = (first / WORD) as u64;
    let mut carry_of_multiple: u64 = (zero / WORD) as u64;
    // Each limb is written one place lower than it was read.
    'limbs: for i in 0..len - 1 {
        let product: u128 = sum[i + 1] as u128 + (left as u128) * (right[i + 1] as u128) + carry as u128;
        carry = (product / WORD) as u64;
        let total: u128 =
            (product % WORD) + (multiple as u128) * (modulus[i + 1] as u128) + carry_of_multiple as u128;
        carry_of_multiple = (total / WORD) as u64;
        sum[i] = (total % WORD) as u64;
    }
    let last: u128 = top as u128 + carry as u128 + carry_of_multiple as u128;
    sum[len - 1] = (last % WORD) as u64;
    (last / WORD) as u64
}

const WORD: u128 = 0x1_0000_0000_0000_0000;

/// `left * right / R`, modulo the modulus.
fn multiply(left: &[u64], right: &[u64], modulus: &[u64], inverse: u64) -> Vec<u64>
{
    let len: usize = modulus.len();
    let mut sum: Vec<u64> = vec![0u64; len];
    let mut top: u64 = 0;
    'rows: for i in 0..len {
        let first: u64 = sum[0].wrapping_add(left[i].wrapping_mul(right[0]));
        let multiple: u64 = first.wrapping_mul(inverse);
        top = row(sum.as_mut_slice(), top, left[i], right, multiple, modulus);
    }
    reduce(sum.as_mut_slice(), top, modulus);
    sum
}

/// R * R, modulo the modulus.
fn r_squared(modulus: &[u64], inverse: u64) -> Vec<u64>
{
    let len: usize = modulus.len();
    // The power of two just below the modulus, doubled until it is R.
    let highest: u64 = modulus[len - 1];
    let mut bit: u64 = 1;
    let mut spare: usize = 64;
    'bits: while bit <= highest / 2 {
        bit = bit * 2;
        spare -= 1;
    }
    let mut power: Vec<u64> = vec![0u64; len];
    power[len - 1] = bit;
    // Then until it is R * 2^n, which six squarings make R * 2^(64 n).
    'doublings: for i in 0..spare + len {
        double(power.as_mut_slice(), modulus);
    }
    'squarings: for j in 0u32..6u32 {
        power = multiply(power.as_slice(), power.as_slice(), modulus, inverse);
    }
    power
}

/// R * b^exponent, modulo the modulus, where `scaled` is R * b. The exponent is above zero.
fn raise(scaled: &[u64], exponent: u64, modulus: &[u64], inverse: u64) -> Vec<u64>
{
    if exponent == 1 {
        return scaled.to_vec();
    }
    let half = raise(scaled, exponent / 2, modulus, inverse);
    let square = multiply(half.as_slice(), half.as_slice(), modulus, inverse);
    if exponent % 2 == 0 {
        return square;
    }
    multiply(square.as_slice(), scaled, modulus, inverse)
}

/// `base` to an odd `exponent` above one, modulo an odd modulus.
pub(crate) fn power(base: &[u64], exponent: u64, modulus: &[u64]) -> Vec<u64>
{
    let inverse = negated_inverse(modulus[0]);
    let squared = r_squared(modulus, inverse);
    let scaled = multiply(base, squared.as_slice(), modulus, inverse);
    let half = raise(scaled.as_slice(), exponent / 2, modulus, inverse);
    let square = multiply(half.as_slice(), half.as_slice(), modulus, inverse);
    // The last factor, which the lowest bit asks for, isn't scaled, and so takes R away.
    multiply(square.as_slice(), base, modulus, inverse)
}
