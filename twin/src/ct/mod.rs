// Made by tools/make_twin.py from proved/ct/src/lib.rt: change that file, not this one.
//! Comparison of secret bytes, proved to say whether they are equal.
//!
//! The time it takes depends on the lengths and not on the bytes, as far as this source shows: no
//! branch and no index comes from a byte. That is not proved, and nothing here proves what a
//! compiler makes of it.

/// 1 if `a` and `b` are the same bytes, and else 0. Lengths are not secret: if they differ, it
/// returns 0 at once. If not, it reads every byte.
pub fn eq(a: &[u8], b: &[u8]) -> u8
{
    if a.len() != b.len() {
        return 0;
    }
    let mut differ: u8 = 0;
    let mut i: usize = 0;
    while i < a.len() {
        differ |= a[i] ^ b[i];
        i += 1;
    }
    is_zero(differ)
}

/// 1 if `x` is 0, and else 0, by arithmetic: only 0 - 1 borrows from the upper half.
#[inline(never)]
fn is_zero(x: u8) -> u8
{
    ((x as u16).wrapping_sub(1) >> 15) as u8
}
