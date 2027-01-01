// Made by tools/make_twin.py from proved/sha256/src/compress.rt: change that file, not this one.
//! The compression function of SHA-256 (FIPS 180-4 §6.2), the padding of the last block (§5.1.1)
//! and the buffer of an unfinished one.
//!
//! A round and a step of the message schedule are functions from arrays to arrays, written out
//! 16 at a time, so that an optimizer keeps every word in a register of its own.

/// H(0), §5.3.3.
pub const INITIAL: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The constants of §4.2.2, for 16 rounds at a time.
const K0: [u32; 16] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
];
const K1: [u32; 16] = [
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
];
const K2: [u32; 16] = [
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
];
const K3: [u32; 16] = [
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The big-endian word at `at`.
#[inline(always)]
fn word(b: &[u8], at: usize) -> u32
{
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Ch, §4.1.2 (4.2).
#[inline(always)]
fn ch(e: u32, f: u32, g: u32) -> u32
{
    g ^ (e & (f ^ g))
}

/// Maj, (4.3).
#[inline(always)]
fn maj(a: u32, b: u32, c: u32) -> u32
{
    b ^ ((a ^ b) & (b ^ c))
}

/// Σ0, (4.4).
#[inline(always)]
fn big0(x: u32) -> u32
{
    x.rotate_right(2) ^ (x.rotate_right(13) ^ x.rotate_right(22))
}

/// Σ1, (4.5).
#[inline(always)]
fn big1(x: u32) -> u32
{
    x.rotate_right(6) ^ (x.rotate_right(11) ^ x.rotate_right(25))
}

/// σ0, (4.6).
#[inline(always)]
fn small0(x: u32) -> u32
{
    x.rotate_right(7) ^ (x.rotate_right(18) ^ (x >> 3))
}

/// σ1, (4.7).
#[inline(always)]
fn small1(x: u32) -> u32
{
    x.rotate_right(17) ^ (x.rotate_right(19) ^ (x >> 10))
}

/// One round, §6.2.2 step 3.
#[inline(always)]
fn round(s: [u32; 8], k: u32, w: u32) -> [u32; 8]
{
    let [a, b, c, d, e, f, g, h] = s;
    let t1 = h.wrapping_add(big1(e)).wrapping_add(ch(e, f, g)).wrapping_add(k).wrapping_add(w);
    let t2 = big0(a).wrapping_add(maj(a, b, c));
    [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g]
}

/// A word of the message schedule from those 16, 15, 7 and 2 places before it, §6.2.2 step 1.
#[inline(always)]
fn next(w16: u32, w15: u32, w7: u32, w2: u32) -> u32
{
    small1(w2).wrapping_add(w7).wrapping_add(small0(w15)).wrapping_add(w16)
}

/// 16 rounds.
#[inline(always)]
fn sixteen(s: [u32; 8], k: [u32; 16], w: [u32; 16]) -> [u32; 8]
{
    let [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15] = k;
    let [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15] = w;
    let s1 = round(s, k0, w0);
    let s2 = round(s1, k1, w1);
    let s3 = round(s2, k2, w2);
    let s4 = round(s3, k3, w3);
    let s5 = round(s4, k4, w4);
    let s6 = round(s5, k5, w5);
    let s7 = round(s6, k6, w6);
    let s8 = round(s7, k7, w7);
    let s9 = round(s8, k8, w8);
    let s10 = round(s9, k9, w9);
    let s11 = round(s10, k10, w10);
    let s12 = round(s11, k11, w11);
    let s13 = round(s12, k12, w12);
    let s14 = round(s13, k13, w13);
    let s15 = round(s14, k14, w14);
    let s16 = round(s15, k15, w15);
    s16
}

/// The 16 words of the schedule after the 16 in `w`.
#[inline(always)]
fn schedule(w: [u32; 16]) -> [u32; 16]
{
    let [w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15] = w;
    let v0 = next(w0, w1, w9, w14);
    let v1 = next(w1, w2, w10, w15);
    let v2 = next(w2, w3, w11, v0);
    let v3 = next(w3, w4, w12, v1);
    let v4 = next(w4, w5, w13, v2);
    let v5 = next(w5, w6, w14, v3);
    let v6 = next(w6, w7, w15, v4);
    let v7 = next(w7, w8, v0, v5);
    let v8 = next(w8, w9, v1, v6);
    let v9 = next(w9, w10, v2, v7);
    let v10 = next(w10, w11, v3, v8);
    let v11 = next(w11, w12, v4, v9);
    let v12 = next(w12, w13, v5, v10);
    let v13 = next(w13, w14, v6, v11);
    let v14 = next(w14, w15, v7, v12);
    let v15 = next(w15, v0, v8, v13);
    [v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15]
}

/// §6.2.2 for one block, which is the 64 bytes of `b`.
fn block(s: [u32; 8], b: &[u8]) -> [u32; 8]
{
    let wa = [
        word(b, 0), word(b, 4), word(b, 8), word(b, 12),
        word(b, 16), word(b, 20), word(b, 24), word(b, 28),
        word(b, 32), word(b, 36), word(b, 40), word(b, 44),
        word(b, 48), word(b, 52), word(b, 56), word(b, 60),
    ];
    let sa = sixteen(s, K0, wa);
    let wb = schedule(wa);
    let sb = sixteen(sa, K1, wb);
    let wc = schedule(wb);
    let sc = sixteen(sb, K2, wc);
    let wd = schedule(wc);
    let sd = sixteen(sc, K3, wd);
    let [a, b, c, d, e, f, g, h] = s;
    let [p, q, r, t, u, v, w, x] = sd;
    [
        a.wrapping_add(p), b.wrapping_add(q), c.wrapping_add(r), d.wrapping_add(t),
        e.wrapping_add(u), f.wrapping_add(v), g.wrapping_add(w), h.wrapping_add(x),
    ]
}

/// Whole blocks, one after another.
pub fn compress(state: &mut [u32; 8], blocks: &[u8])
{
    let count = blocks.len() / 64;
    let mut s = *state;
    for i in 0..count {
        s = block(s, &blocks[i * 64..i * 64 + 64]);
    }
    *state = s;
}
