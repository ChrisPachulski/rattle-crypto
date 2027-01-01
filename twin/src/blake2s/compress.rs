// Made by tools/make_twin.py from proved/blake2s/src/compress.rt: change that file, not this one.
//! The compression function F of BLAKE2s (RFC 7693, sections 3.1 and 3.2). v[0..15] is four rows
//! of four words, so that four calls of G run side by side.

use crate::blake2s::lanes;
use crate::blake2s::lanes::Row;

/// Four calls of G, one for each column of the rows.
#[inline(always)]
fn mix(a: Row, b: Row, c: Row, d: Row, x: Row, y: Row) -> (Row, Row, Row, Row)
{
    let a1 = lanes::add3(a, b, x);
    let d1 = lanes::xor_rotate16(d, a1);
    let c1 = lanes::add(c, d1);
    let b1 = lanes::xor_rotate12(b, c1);
    let a2 = lanes::add3(a1, b1, y);
    let d2 = lanes::xor_rotate8(d1, a2);
    let c2 = lanes::add(c1, d2);
    let b2 = lanes::xor_rotate7(b1, c2);
    (a2, b2, c2, d2)
}

/// One round: the columns, and then the diagonals. Its sixteen words come in the order of SIGMA.
#[inline(always)]
fn round(
    v: (Row, Row, Row, Row),
    x0: u32, x1: u32, x2: u32, x3: u32, x4: u32, x5: u32, x6: u32, x7: u32,
    x8: u32, x9: u32, x10: u32, x11: u32, x12: u32, x13: u32, x14: u32, x15: u32,
) -> (Row, Row, Row, Row)
{
    let (a, b, c, d) = v;
    let (a1, b1, c1, d1) = mix(a, b, c, d, lanes::row(x0, x2, x4, x6), lanes::row(x1, x3, x5, x7));
    let b2 = lanes::from_word1(b1);
    let c2 = lanes::from_word2(c1);
    let d2 = lanes::from_word3(d1);
    let (a3, b3, c3, d3) = mix(a1, b2, c2, d2, lanes::row(x8, x10, x12, x14), lanes::row(x9, x11, x13, x15));
    (a3, lanes::from_word3(b3), lanes::from_word2(c3), lanes::from_word1(d3))
}

/// The words of a block.
#[inline(always)]
fn load(block: &[u8; 64]) -> [u32; 16]
{
    let (parts, _) = block.as_chunks::<4>();
    [
        u32::from_le_bytes(parts[0]),
        u32::from_le_bytes(parts[1]),
        u32::from_le_bytes(parts[2]),
        u32::from_le_bytes(parts[3]),
        u32::from_le_bytes(parts[4]),
        u32::from_le_bytes(parts[5]),
        u32::from_le_bytes(parts[6]),
        u32::from_le_bytes(parts[7]),
        u32::from_le_bytes(parts[8]),
        u32::from_le_bytes(parts[9]),
        u32::from_le_bytes(parts[10]),
        u32::from_le_bytes(parts[11]),
        u32::from_le_bytes(parts[12]),
        u32::from_le_bytes(parts[13]),
        u32::from_le_bytes(parts[14]),
        u32::from_le_bytes(parts[15]),
    ]
}

/// h := F(h, block, t, f).
pub fn compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, f: bool)
{
    let [m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15] = load(block);
    let [h0, h1, h2, h3, h4, h5, h6, h7] = *h;
    let inverted: u32 = if f { 0xffff_ffff } else { 0 };
    let v = (
        lanes::row(h0, h1, h2, h3),
        lanes::row(h4, h5, h6, h7),
        lanes::row(0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a),
        lanes::row(
            0x510e_527f ^ ((t % 0x1_0000_0000) as u32),
            0x9b05_688c ^ ((t >> 32) as u32),
            0x1f83_d9ab ^ inverted,
            0x5be0_cd19,
        ),
    );
    let v1 = round(v, m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    let v2 = round(v1, m14, m10, m4, m8, m9, m15, m13, m6, m1, m12, m0, m2, m11, m7, m5, m3);
    let v3 = round(v2, m11, m8, m12, m0, m5, m2, m15, m13, m10, m14, m3, m6, m7, m1, m9, m4);
    let v4 = round(v3, m7, m9, m3, m1, m13, m12, m11, m14, m2, m6, m5, m10, m4, m0, m15, m8);
    let v5 = round(v4, m9, m0, m5, m7, m2, m4, m10, m15, m14, m1, m11, m12, m6, m8, m3, m13);
    let v6 = round(v5, m2, m12, m6, m10, m0, m11, m8, m3, m4, m13, m7, m5, m15, m14, m1, m9);
    let v7 = round(v6, m12, m5, m1, m15, m14, m13, m4, m10, m0, m7, m6, m3, m9, m2, m8, m11);
    let v8 = round(v7, m13, m11, m7, m14, m12, m1, m3, m9, m5, m0, m15, m4, m8, m6, m2, m10);
    let v9 = round(v8, m6, m15, m14, m9, m11, m3, m0, m8, m12, m2, m13, m7, m1, m4, m10, m5);
    let v10 = round(v9, m10, m2, m8, m4, m7, m6, m1, m5, m15, m11, m9, m14, m3, m12, m13, m0);
    let (a, b, c, d) = v10;
    let [a0, a1, a2, a3] = lanes::words(a);
    let [b0, b1, b2, b3] = lanes::words(b);
    let [c0, c1, c2, c3] = lanes::words(c);
    let [d0, d1, d2, d3] = lanes::words(d);
    *h = [
        h0 ^ a0 ^ c0,
        h1 ^ a1 ^ c1,
        h2 ^ a2 ^ c2,
        h3 ^ a3 ^ c3,
        h4 ^ b0 ^ d0,
        h5 ^ b1 ^ d1,
        h6 ^ b2 ^ d2,
        h7 ^ b3 ^ d3,
    ];
}
