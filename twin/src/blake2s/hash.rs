// Made by tools/make_twin.py from proved/blake2s/src/hash.rt: change that file, not this one.
// `update` and the model of `Blake2s` follow packages/blake2/src/blake2b.rt (BLAKE2b) of
// github.com/rattlebell/fundamentals at commit 47daff1a4202. Licensed under the Apache License,
// Version 2.0. Modified for rattle-crypto, 2026-12-31.

//! BLAKE2s of a message that comes in parts.

use crate::blake2s::compress::compress;

/// BLAKE2s in progress, without a key.
#[derive(Clone, Copy)]
pub struct Blake2s {
    /// The state after the blocks before `block`.
    h: [u32; 8],
    /// The bytes in those blocks, modulo 2^64.
    before: u64,
    /// The last block so far, of which `filled` bytes are taken. A full block waits here until more
    /// data comes, since the last one is compressed in another way.
    block: [u8; 64],
    filled: usize,
    output_size: usize,
}

impl Blake2s {
    /// A hash with a digest of `output_size` bytes, or `None` above 32. The size is part of the
    /// hash, so a short digest isn't the start of a long one. RFC 7693 allows 1 to 32; the digest
    /// of no bytes, which the `blake2` crate also gives, is empty.
    pub fn new(output_size: usize) -> Option<Blake2s>
    {
        if output_size > 32 {
            return None;
        }
        // 0x6a09e667 is IV[0], and the parameter block's first word is 0x01010000 with the size.
        let first: u32 = 0x6a09_e667 ^ 0x0101_0000 ^ (output_size as u32);
        Some(Blake2s {
            h: [
                first,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            before: 0,
            block: [0u8; 64],
            filled: 0,
            output_size,
        })
    }

    /// The length of the digest in bytes.
    pub fn output_size(&self) -> usize
    {
        self.output_size
    }

    /// Takes `data` as the next part of the message.
    pub fn update(&mut self, data: &[u8])
    {
        let mut rest = data;
        while !rest.is_empty() {
            if self.filled == 64 {
                self.before = self.before.wrapping_add(64);
                compress(&mut self.h, &self.block, self.before, false);
                self.filled = 0;
            }
            let (part, after) = rest.split_at(rest.len().min(64 - self.filled));
            let end = self.filled + part.len();
            self.block[self.filled..end].copy_from_slice(part);
            self.filled = end;
            rest = after;
        }
    }

    /// Writes the digest to `out`, which must be as long as the output size. Otherwise it leaves
    /// `out` as it is and gives `false`.
    pub fn finalize_into(self, out: &mut [u8]) -> bool
    {
        if out.len() != self.output_size {
            return false;
        }
        let bytes = self.last_state();
        out.copy_from_slice(&bytes[..self.output_size]);
        true
    }

    /// The bytes of the state after the last block, of which the digest is the first ones.
    fn last_state(self) -> [u8; 32]
    {
        let mut last = self.block;
        last[self.filled..].fill(0);
        let mut h = self.h;
        compress(&mut h, &last, self.before.wrapping_add(self.filled as u64), true);
        bytes_of(&h)
    }
}

/// The words' bytes, the lowest first.
fn bytes_of(h: &[u32; 8]) -> [u8; 32]
{
    let [h0, h1, h2, h3, h4, h5, h6, h7] = *h;
    let [b0, b1, b2, b3] = h0.to_le_bytes();
    let [b4, b5, b6, b7] = h1.to_le_bytes();
    let [b8, b9, b10, b11] = h2.to_le_bytes();
    let [b12, b13, b14, b15] = h3.to_le_bytes();
    let [b16, b17, b18, b19] = h4.to_le_bytes();
    let [b20, b21, b22, b23] = h5.to_le_bytes();
    let [b24, b25, b26, b27] = h6.to_le_bytes();
    let [b28, b29, b30, b31] = h7.to_le_bytes();
    [
        b0, b1, b2, b3, b4, b5, b6, b7,
        b8, b9, b10, b11, b12, b13, b14, b15,
        b16, b17, b18, b19, b20, b21, b22, b23,
        b24, b25, b26, b27, b28, b29, b30, b31,
    ]
}

/// BLAKE2s-256 of `data`.
pub fn blake2s256(data: &[u8]) -> [u8; 32]
{
    let mut out = [0u8; 32];
    if let Some(mut state) = Blake2s::new(32) {
        state.update(data);
        let _written = state.finalize_into(&mut out);
    }
    out
}
