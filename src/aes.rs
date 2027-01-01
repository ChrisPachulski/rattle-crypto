//! AES-256 encryption of four blocks at a time, bitsliced.
//!
//! Eight 64-bit words hold one bit of each of the 64 state bytes. The S-box is
//! Boyar and Peralta's circuit of about 115 gates, so no table is indexed and
//! nothing branches on the key or the data. The layout is that of BearSSL's
//! `aes_ct64` by Thomas Pornin.

const ROUNDS: usize = 14;

#[derive(Clone)]
pub(crate) struct Aes256 {
    /// One bitsliced key a round, the same in all four blocks.
    keys: [[u64; 8]; ROUNDS + 1],
}

impl Aes256 {
    pub(crate) fn new(key: &[u8; 32]) -> Aes256 {
        // FIPS 197's key schedule, over little-endian words.
        let mut words = [0u32; 4 * (ROUNDS + 1)];
        for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        let mut constant: u32 = 1;
        for i in 8..words.len() {
            let mut word = words[i - 1];
            if i % 8 == 0 {
                word = substitute(word.rotate_right(8)) ^ constant;
                constant <<= 1;
            } else if i % 8 == 4 {
                word = substitute(word);
            }
            words[i] = words[i - 8] ^ word;
        }

        let mut keys = [[0u64; 8]; ROUNDS + 1];
        for (key, w) in keys.iter_mut().zip(words.chunks_exact(4)) {
            let (even, odd) = spread(w[0], w[1], w[2], w[3]);
            *key = [even, even, even, even, odd, odd, odd, odd];
            transpose(key);
        }
        Aes256 { keys }
    }

    /// Encrypts four blocks, each four little-endian words.
    pub(crate) fn encrypt4(&self, blocks: &mut [u32; 16]) {
        let mut q = [0u64; 8];
        for i in 0..4usize {
            let (even, odd) = spread(
                blocks[i * 4],
                blocks[i * 4 + 1],
                blocks[i * 4 + 2],
                blocks[i * 4 + 3],
            );
            q[i] = even;
            q[i + 4] = odd;
        }
        transpose(&mut q);
        add_key(&mut q, &self.keys[0]);
        for round in 1..ROUNDS {
            sub_bytes(&mut q);
            shift_rows(&mut q);
            mix_columns(&mut q);
            add_key(&mut q, &self.keys[round]);
        }
        sub_bytes(&mut q);
        shift_rows(&mut q);
        add_key(&mut q, &self.keys[ROUNDS]);
        transpose(&mut q);
        for i in 0..4usize {
            let words = gather(q[i], q[i + 4]);
            blocks[i * 4] = words[0];
            blocks[i * 4 + 1] = words[1];
            blocks[i * 4 + 2] = words[2];
            blocks[i * 4 + 3] = words[3];
        }
    }
}

/// The S-box on each byte of one word of the key schedule.
fn substitute(word: u32) -> u32 {
    let mut q = [u64::from(word), 0, 0, 0, 0, 0, 0, 0];
    transpose(&mut q);
    sub_bytes(&mut q);
    transpose(&mut q);
    q[0] as u32
}

#[inline(always)]
fn add_key(q: &mut [u64; 8], key: &[u64; 8]) {
    q[0] ^= key[0];
    q[1] ^= key[1];
    q[2] ^= key[2];
    q[3] ^= key[3];
    q[4] ^= key[4];
    q[5] ^= key[5];
    q[6] ^= key[6];
    q[7] ^= key[7];
}

/// Spreads a block over two words, a byte in every other one.
#[inline(always)]
fn spread(w0: u32, w1: u32, w2: u32, w3: u32) -> (u64, u64) {
    let widen = |w: u32| -> u64 {
        let x = u64::from(w);
        let x = (x | (x << 16)) & 0x0000_ffff_0000_ffff;
        (x | (x << 8)) & 0x00ff_00ff_00ff_00ff
    };
    (widen(w0) | (widen(w2) << 8), widen(w1) | (widen(w3) << 8))
}

/// Undoes `spread`.
#[inline(always)]
fn gather(even: u64, odd: u64) -> [u32; 4] {
    let narrow = |x: u64| -> u32 {
        let x = x & 0x00ff_00ff_00ff_00ff;
        let x = (x | (x >> 8)) & 0x0000_ffff_0000_ffff;
        (x | (x >> 16)) as u32
    };
    [
        narrow(even),
        narrow(odd),
        narrow(even >> 8),
        narrow(odd >> 8),
    ]
}

macro_rules! swap_bits {
    ($low:expr, $high:expr, $mask:expr, $shift:expr) => {{
        let (a, b): (u64, u64) = ($low, $high);
        $low = (a & $mask) | ((b & $mask) << $shift);
        $high = ((a & !$mask) >> $shift) | (b & !$mask);
    }};
}

/// Transposes each 8 by 8 square of bits, to and from bitsliced form.
#[inline(always)]
fn transpose(q: &mut [u64; 8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *q;
    swap_bits!(a, b, 0x5555_5555_5555_5555u64, 1u32);
    swap_bits!(c, d, 0x5555_5555_5555_5555u64, 1u32);
    swap_bits!(e, f, 0x5555_5555_5555_5555u64, 1u32);
    swap_bits!(g, h, 0x5555_5555_5555_5555u64, 1u32);

    swap_bits!(a, c, 0x3333_3333_3333_3333u64, 2u32);
    swap_bits!(b, d, 0x3333_3333_3333_3333u64, 2u32);
    swap_bits!(e, g, 0x3333_3333_3333_3333u64, 2u32);
    swap_bits!(f, h, 0x3333_3333_3333_3333u64, 2u32);

    swap_bits!(a, e, 0x0f0f_0f0f_0f0f_0f0fu64, 4u32);
    swap_bits!(b, f, 0x0f0f_0f0f_0f0f_0f0fu64, 4u32);
    swap_bits!(c, g, 0x0f0f_0f0f_0f0f_0f0fu64, 4u32);
    swap_bits!(d, h, 0x0f0f_0f0f_0f0f_0f0fu64, 4u32);
    *q = [a, b, c, d, e, f, g, h];
}

/// The S-box on all 64 bytes (Boyar and Peralta, "A new combinational logic
/// minimization technique with applications to cryptology").
#[inline(always)]
fn sub_bytes(q: &mut [u64; 8]) {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = *q;

    // The top linear layer.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // The middle: an inversion in GF(2^8).
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // The bottom linear layer.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

#[inline(always)]
fn shift_rows(q: &mut [u64; 8]) {
    for x in q.iter_mut() {
        let v = *x;
        *x = (v & 0x0000_0000_0000_ffff)
            | ((v & 0x0000_0000_fff0_0000) >> 4)
            | ((v & 0x0000_0000_000f_0000) << 12)
            | ((v & 0x0000_ff00_0000_0000) >> 8)
            | ((v & 0x0000_00ff_0000_0000) << 8)
            | ((v & 0xf000_0000_0000_0000) >> 12)
            | ((v & 0x0fff_0000_0000_0000) << 4);
    }
}

#[inline(always)]
fn mix_columns(q: &mut [u64; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let r0 = q0.rotate_right(16);
    let r1 = q1.rotate_right(16);
    let r2 = q2.rotate_right(16);
    let r3 = q3.rotate_right(16);
    let r4 = q4.rotate_right(16);
    let r5 = q5.rotate_right(16);
    let r6 = q6.rotate_right(16);
    let r7 = q7.rotate_right(16);
    let carry = q7 ^ r7;
    *q = [
        carry ^ r0 ^ (q0 ^ r0).rotate_right(32),
        q0 ^ r0 ^ carry ^ r1 ^ (q1 ^ r1).rotate_right(32),
        q1 ^ r1 ^ r2 ^ (q2 ^ r2).rotate_right(32),
        q2 ^ r2 ^ carry ^ r3 ^ (q3 ^ r3).rotate_right(32),
        q3 ^ r3 ^ carry ^ r4 ^ (q4 ^ r4).rotate_right(32),
        q4 ^ r4 ^ r5 ^ (q5 ^ r5).rotate_right(32),
        q5 ^ r5 ^ r6 ^ (q6 ^ r6).rotate_right(32),
        q6 ^ r6 ^ r7 ^ carry.rotate_right(32),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{decode, encode};

    /// Multiplies in AES's field.
    fn times(a: u8, b: u8) -> u8 {
        let (mut a, mut out) = (a, 0u8);
        for bit in 0..8u32 {
            if (b >> bit) & 1 == 1 {
                out ^= a;
            }
            a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        }
        out
    }

    /// The circuit against FIPS 197's definition, for every byte.
    #[test]
    fn the_s_box_is_the_definition() {
        for x in 0..=255u8 {
            let inverse = (0..=255u8).find(|&y| times(x, y) == 1).unwrap_or(0);
            let want = inverse
                ^ inverse.rotate_left(1)
                ^ inverse.rotate_left(2)
                ^ inverse.rotate_left(3)
                ^ inverse.rotate_left(4)
                ^ 0x63;
            let word = u32::from(x) * 0x0101_0101;
            assert_eq!(substitute(word), u32::from(want) * 0x0101_0101, "{x}");
        }
    }

    fn block(aes: &Aes256, lanes: [&str; 4]) -> Vec<String> {
        let mut words = [0u32; 16];
        for (i, lane) in lanes.iter().enumerate() {
            for (j, b) in decode(lane).chunks_exact(4).enumerate() {
                words[i * 4 + j] = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            }
        }
        aes.encrypt4(&mut words);
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        bytes.chunks_exact(16).map(encode).collect()
    }

    /// FIPS 197 C.3, and NIST SP 800-38A F.1.5 with one block in each lane.
    #[test]
    fn published_vectors() {
        let key: [u8; 32] =
            decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .as_slice()
                .try_into()
                .unwrap();
        let one = "00112233445566778899aabbccddeeff";
        assert_eq!(
            block(&Aes256::new(&key), [one, one, one, one]),
            vec!["8ea2b7ca516745bfeafc49904b496089"; 4]
        );

        let key: [u8; 32] =
            decode("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .as_slice()
                .try_into()
                .unwrap();
        assert_eq!(
            block(
                &Aes256::new(&key),
                [
                    "6bc1bee22e409f96e93d7e117393172a",
                    "ae2d8a571e03ac9c9eb76fac45af8e51",
                    "30c81c46a35ce411e5fbc1191a0a52ef",
                    "f69f2445df4f9b17ad2b417be66c3710",
                ]
            ),
            vec![
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
                "591ccb10d410ed26dc5ba74a31362870",
                "b6ed21b99ca6f4f9f153e7b1beafed1d",
                "23304b7a39f9f3ff067d8d8f9e24ecc7",
            ]
        );
    }
}
