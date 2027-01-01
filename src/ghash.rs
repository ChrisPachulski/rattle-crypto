//! GHASH (NIST SP 800-38D) without carry-less multiply instructions or tables.
//!
//! An integer multiply is carry-less if the ones of its operands lie far enough
//! apart for the carries to fall into gaps. The method is that of BearSSL's
//! `ghash_ctmul64` by Thomas Pornin: only the low half of a product is safe, so
//! the high half comes from the product of the bit-reversed operands. A 64-bit
//! multiply takes the same time for all operands on x86-64.

pub(crate) struct Ghash {
    high: u64,
    low: u64,
    key: HashKey,
}

/// The subkey's halves, their sum, and the reverse of each.
#[derive(Clone)]
pub(crate) struct HashKey {
    low: u64,
    high: u64,
    sum: u64,
    low_reversed: u64,
    high_reversed: u64,
    sum_reversed: u64,
}

impl HashKey {
    /// From the two big-endian halves of the encrypted zero block.
    pub(crate) fn new(high: u64, low: u64) -> HashKey {
        let (high_reversed, low_reversed) = (high.reverse_bits(), low.reverse_bits());
        HashKey {
            low,
            high,
            sum: low ^ high,
            low_reversed,
            high_reversed,
            sum_reversed: low_reversed ^ high_reversed,
        }
    }
}

impl Ghash {
    pub(crate) fn new(key: &HashKey) -> Ghash {
        Ghash {
            high: 0,
            low: 0,
            key: key.clone(),
        }
    }

    /// Hashes `data`, with zeros up to the end of its last block.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let blocks = data.chunks_exact(16);
        let tail = blocks.remainder();
        for block in blocks {
            self.block(half(block, 0), half(block, 8));
        }
        if !tail.is_empty() {
            let mut last = [0u8; 16];
            last[..tail.len()].copy_from_slice(tail);
            self.block(half(&last, 0), half(&last, 8));
        }
    }

    /// Hashes the closing block of two bit lengths and gives both halves.
    pub(crate) fn finish(mut self, aad_len: usize, text_len: usize) -> (u64, u64) {
        self.block(
            (aad_len as u64).wrapping_mul(8),
            (text_len as u64).wrapping_mul(8),
        );
        (self.high, self.low)
    }

    fn block(&mut self, high: u64, low: u64) {
        let y1 = self.high ^ high;
        let y0 = self.low ^ low;
        let y1r = y1.reverse_bits();
        let y0r = y0.reverse_bits();
        let key = &self.key;

        // Karatsuba over the halves, once for the low 64 bits of each product
        // and once reversed for the rest.
        let z0 = multiply(y0, key.low);
        let z1 = multiply(y1, key.high);
        let z2 = multiply(y0 ^ y1, key.sum) ^ z0 ^ z1;
        let z0h = multiply(y0r, key.low_reversed);
        let z1h = multiply(y1r, key.high_reversed);
        let z2h = multiply(y0r ^ y1r, key.sum_reversed) ^ z0h ^ z1h;
        let z0h = z0h.reverse_bits() >> 1;
        let z1h = z1h.reverse_bits() >> 1;
        let z2h = z2h.reverse_bits() >> 1;

        let v0 = z0;
        let v1 = z0h ^ z2;
        let v2 = z1 ^ z2h;
        let v3 = z1h;

        // GHASH's bits are reversed, which moves the product by one.
        let v3 = (v3 << 1) | (v2 >> 63);
        let v2 = (v2 << 1) | (v1 >> 63);
        let v1 = (v1 << 1) | (v0 >> 63);
        let v0 = v0 << 1;

        // Reduce by x^128 + x^7 + x^2 + x + 1.
        let v2 = v2 ^ v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        let v1 = v1 ^ (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        let v3 = v3 ^ v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        let v2 = v2 ^ (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        self.high = v3;
        self.low = v2;
    }
}

#[inline(always)]
fn half(block: &[u8], at: usize) -> u64 {
    let bytes = &block[at..at + 8];
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// The low 64 bits of a carry-less product.
#[inline(always)]
fn multiply(x: u64, y: u64) -> u64 {
    const M0: u64 = 0x1111_1111_1111_1111;
    const M1: u64 = 0x2222_2222_2222_2222;
    const M2: u64 = 0x4444_4444_4444_4444;
    const M3: u64 = 0x8888_8888_8888_8888;
    let (x0, x1, x2, x3) = (x & M0, x & M1, x & M2, x & M3);
    let (y0, y1, y2, y3) = (y & M0, y & M1, y & M2, y & M3);
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiply_is_carry_less() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut cases: Vec<(u64, u64)> = vec![(u64::MAX, u64::MAX), (0, u64::MAX), (1 << 63, 3)];
        for _ in 0..500 {
            cases.push((next(), next()));
        }
        for (x, y) in cases {
            let mut want: u64 = 0;
            for bit in 0..64u32 {
                if (y >> bit) & 1 == 1 {
                    want ^= x << bit;
                }
            }
            assert_eq!(multiply(x, y), want, "{x:#x} {y:#x}");
        }
    }
}
