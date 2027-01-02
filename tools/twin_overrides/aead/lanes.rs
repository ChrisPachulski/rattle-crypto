// Written by hand: stands for proved/aead/src/lanes.rt, whose SIMD types stable Rust doesn't have.
//! Four words of 64 bits at a time. Each lane works by itself.

/// One word in each of the four lanes.
pub(crate) type Row = [u64; 4];

#[inline(always)]
pub(crate) fn row(a: u64, b: u64, c: u64, d: u64) -> Row {
    [a, b, c, d]
}

#[inline(always)]
pub(crate) fn words(a: Row) -> [u64; 4] {
    a
}

/// The same word in every lane.
#[inline(always)]
pub(crate) fn all(x: u64) -> Row {
    [x; 4]
}

#[inline(always)]
pub(crate) fn xor(a: Row, b: Row) -> Row {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

#[inline(always)]
pub(crate) fn and(a: Row, b: Row) -> Row {
    [a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3]]
}

#[inline(always)]
pub(crate) fn or(a: Row, b: Row) -> Row {
    [a[0] | b[0], a[1] | b[1], a[2] | b[2], a[3] | b[3]]
}

/// The bits in which `a` and `b` agree.
#[inline(always)]
pub(crate) fn xnor(a: Row, b: Row) -> Row {
    [!(a[0] ^ b[0]), !(a[1] ^ b[1]), !(a[2] ^ b[2]), !(a[3] ^ b[3])]
}

#[inline(always)]
pub(crate) fn up(a: Row, by: u64) -> Row {
    [a[0] << by, a[1] << by, a[2] << by, a[3] << by]
}

#[inline(always)]
pub(crate) fn down(a: Row, by: u64) -> Row {
    [a[0] >> by, a[1] >> by, a[2] >> by, a[3] >> by]
}

/// The products of the lower halves of the words.
#[inline(always)]
pub(crate) fn multiply(a: Row, b: Row) -> Row {
    [
        (a[0] & 0xffff_ffff) * (b[0] & 0xffff_ffff),
        (a[1] & 0xffff_ffff) * (b[1] & 0xffff_ffff),
        (a[2] & 0xffff_ffff) * (b[2] & 0xffff_ffff),
        (a[3] & 0xffff_ffff) * (b[3] & 0xffff_ffff),
    ]
}

/// Each word turned right by 16 bits.
#[inline(always)]
pub(crate) fn turn16(a: Row) -> Row {
    [a[0].rotate_right(16), a[1].rotate_right(16), a[2].rotate_right(16), a[3].rotate_right(16)]
}

/// Each word turned right by 32 bits.
#[inline(always)]
pub(crate) fn turn32(a: Row) -> Row {
    [a[0].rotate_right(32), a[1].rotate_right(32), a[2].rotate_right(32), a[3].rotate_right(32)]
}
