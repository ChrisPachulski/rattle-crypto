// Made by tools/make_twin.py from proved/rsa/src/limbs.rt: change that file, not this one.
//! Large numbers as `u64` limbs, the lowest first. `specs.value` is the number that limbs stand for.

/// The limbs of a big-endian number.
pub(crate) fn from_bytes(bytes: &[u8]) -> Vec<u64>
{
    let mut limbs: Vec<u64> = Vec::with_capacity(bytes.len() / 8 + 1);
    let mut end: usize = bytes.len();
    'words: while end >= 8 {
        let at: usize = end - 8;
        limbs.push(u64::from_be_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ]));
        end = at;
    }
    if end > 0 {
        let mut top: u64 = 0;
        'octets: for i in 0..end {
            top = top * 256 + bytes[i] as u64;
        }
        limbs.push(top);
    }
    limbs
}

/// Compares two numbers of as many limbs.
pub(crate) fn is_less(left: &[u64], right: &[u64]) -> bool
{
    let mut i: usize = left.len();
    'limbs: while i > 0 {
        i -= 1;
        if left[i] != right[i] {
            return left[i] < right[i];
        }
    }
    false
}

/// Whether two numbers of as many limbs are the same.
pub(crate) fn is_equal(left: &[u64], right: &[u64]) -> bool
{
    !is_less(left, right) && !is_less(right, left)
}

pub(crate) fn is_zero(number: &[u64]) -> bool
{
    'limbs: for i in 0..number.len() {
        if number[i] != 0 {
            return false;
        }
    }
    true
}

/// `number - amount`, and 1 if it had to borrow from the limb after the last.
pub(crate) fn subtract(number: &mut [u64], amount: &[u64]) -> u64
{
    let mut borrow: u64 = 0;
    'limbs: for i in 0..number.len() {
        let (difference, first) = number[i].overflowing_sub(amount[i]);
        let (rest, second) = difference.overflowing_sub(borrow);
        number[i] = rest;
        borrow = if first || second { 1 } else { 0 };
    }
    borrow
}
