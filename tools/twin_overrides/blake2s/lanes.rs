// Written by hand: stands for proved/blake2s/src/lanes.rt, whose SIMD types stable Rust doesn't have.
//! Four words at a time.

/// Four words of BLAKE2s's vector v.
pub type Row = [u32; 4];

#[inline(always)]
pub fn row(w0: u32, w1: u32, w2: u32, w3: u32) -> Row {
    [w0, w1, w2, w3]
}

#[inline(always)]
pub fn words(a: Row) -> [u32; 4] {
    a
}

#[inline(always)]
pub fn add(a: Row, b: Row) -> Row {
    [a[0].wrapping_add(b[0]), a[1].wrapping_add(b[1]), a[2].wrapping_add(b[2]), a[3].wrapping_add(b[3])]
}

#[inline(always)]
pub fn add3(a: Row, b: Row, x: Row) -> Row {
    add(add(a, b), x)
}

#[inline(always)]
fn xor_rotate(a: Row, b: Row, by: u32) -> Row {
    [
        (a[0] ^ b[0]).rotate_right(by),
        (a[1] ^ b[1]).rotate_right(by),
        (a[2] ^ b[2]).rotate_right(by),
        (a[3] ^ b[3]).rotate_right(by),
    ]
}

#[inline(always)]
pub fn xor_rotate16(a: Row, b: Row) -> Row {
    xor_rotate(a, b, 16)
}

#[inline(always)]
pub fn xor_rotate12(a: Row, b: Row) -> Row {
    xor_rotate(a, b, 12)
}

#[inline(always)]
pub fn xor_rotate8(a: Row, b: Row) -> Row {
    xor_rotate(a, b, 8)
}

#[inline(always)]
pub fn xor_rotate7(a: Row, b: Row) -> Row {
    xor_rotate(a, b, 7)
}

#[inline(always)]
pub fn from_word1(a: Row) -> Row {
    [a[1], a[2], a[3], a[0]]
}

#[inline(always)]
pub fn from_word2(a: Row) -> Row {
    [a[2], a[3], a[0], a[1]]
}

#[inline(always)]
pub fn from_word3(a: Row) -> Row {
    [a[3], a[0], a[1], a[2]]
}
