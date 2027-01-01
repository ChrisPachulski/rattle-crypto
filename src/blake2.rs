//! BLAKE2s (RFC 7693) without a key, with the names of the `blake2` crate.

use digest::{InvalidBufferSize, InvalidOutputSize, Update, VariableOutput};

pub mod digest {
    //! The traits and errors that `blake2::digest` has.

    use std::fmt;

    /// Longer than the hash's longest output.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InvalidOutputSize;

    impl fmt::Display for InvalidOutputSize {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("invalid output size")
        }
    }

    impl std::error::Error for InvalidOutputSize {}

    /// Not the length that the hash was made for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InvalidBufferSize;

    impl fmt::Display for InvalidBufferSize {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("invalid buffer length")
        }
    }

    impl std::error::Error for InvalidBufferSize {}

    pub trait Update {
        fn update(&mut self, data: &[u8]);
    }

    pub trait VariableOutput: Sized {
        fn new(output_size: usize) -> Result<Self, InvalidOutputSize>;
        fn output_size(&self) -> usize;
        fn finalize_variable(self, out: &mut [u8]) -> Result<(), InvalidBufferSize>;
    }
}

static IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// BLAKE2s with an output of 0 to 32 bytes. The length is part of the hash, so
/// a short output isn't the start of a long one.
#[derive(Clone)]
pub struct Blake2sVar {
    state: [u32; 8],
    /// The last block so far. It is only hashed once more data follows.
    block: [u8; 64],
    filled: usize,
    length: u64,
    output_size: usize,
}

impl VariableOutput for Blake2sVar {
    fn new(output_size: usize) -> Result<Blake2sVar, InvalidOutputSize> {
        if output_size > 32 {
            return Err(InvalidOutputSize);
        }
        let mut state = IV;
        state[0] ^= 0x0101_0000 ^ (output_size as u32);
        Ok(Blake2sVar {
            state,
            block: [0u8; 64],
            filled: 0,
            length: 0,
            output_size,
        })
    }

    fn output_size(&self) -> usize {
        self.output_size
    }

    fn finalize_variable(self, out: &mut [u8]) -> Result<(), InvalidBufferSize> {
        if out.len() != self.output_size {
            return Err(InvalidBufferSize);
        }
        let mut hash = self;
        for b in hash.block[hash.filled..].iter_mut() {
            *b = 0;
        }
        hash.length = hash.length.wrapping_add(hash.filled as u64);
        compress(&mut hash.state, &hash.block, hash.length, true);
        for (bytes, word) in out.chunks_mut(4).zip(hash.state.iter()) {
            bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
        }
        Ok(())
    }
}

impl Update for Blake2sVar {
    fn update(&mut self, data: &[u8]) {
        let mut rest = data;
        while !rest.is_empty() {
            if self.filled == 64 {
                self.length = self.length.wrapping_add(64);
                compress(&mut self.state, &self.block, self.length, false);
                self.filled = 0;
            }
            let take = rest.len().min(64 - self.filled);
            self.block[self.filled..self.filled + take].copy_from_slice(&rest[..take]);
            self.filled += take;
            rest = &rest[take..];
        }
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64], length: u64, last: bool) {
    let mut m = [0u32; 16];
    for (word, b) in m.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    }
    let [
        mut a0,
        mut a1,
        mut a2,
        mut a3,
        mut b0,
        mut b1,
        mut b2,
        mut b3,
    ] = *state;
    let [
        mut c0,
        mut c1,
        mut c2,
        mut c3,
        mut d0,
        mut d1,
        mut d2,
        mut d3,
    ] = IV;
    d0 ^= length as u32;
    d1 ^= (length >> 32) as u32;
    if last {
        d2 = !d2;
    }

    macro_rules! mix {
        ($a:ident, $b:ident, $c:ident, $d:ident, $x:literal, $y:literal) => {
            $a = $a.wrapping_add($b).wrapping_add(m[$x]);
            $d = ($d ^ $a).rotate_right(16);
            $c = $c.wrapping_add($d);
            $b = ($b ^ $c).rotate_right(12);
            $a = $a.wrapping_add($b).wrapping_add(m[$y]);
            $d = ($d ^ $a).rotate_right(8);
            $c = $c.wrapping_add($d);
            $b = ($b ^ $c).rotate_right(7);
        };
    }
    // The columns, then the diagonals. The words of the message are written out
    // so that no index has to be loaded or checked.
    macro_rules! round {
        ($s0:literal $s1:literal $s2:literal $s3:literal $s4:literal $s5:literal $s6:literal $s7:literal
         $s8:literal $s9:literal $s10:literal $s11:literal $s12:literal $s13:literal $s14:literal $s15:literal) => {
            mix!(a0, b0, c0, d0, $s0, $s1);
            mix!(a1, b1, c1, d1, $s2, $s3);
            mix!(a2, b2, c2, d2, $s4, $s5);
            mix!(a3, b3, c3, d3, $s6, $s7);
            mix!(a0, b1, c2, d3, $s8, $s9);
            mix!(a1, b2, c3, d0, $s10, $s11);
            mix!(a2, b3, c0, d1, $s12, $s13);
            mix!(a3, b0, c1, d2, $s14, $s15);
        };
    }
    round!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
    round!(14 10 4 8 9 15 13 6 1 12 0 2 11 7 5 3);
    round!(11 8 12 0 5 2 15 13 10 14 3 6 7 1 9 4);
    round!(7 9 3 1 13 12 11 14 2 6 5 10 4 0 15 8);
    round!(9 0 5 7 2 4 10 15 14 1 11 12 6 8 3 13);
    round!(2 12 6 10 0 11 8 3 4 13 7 5 15 14 1 9);
    round!(12 5 1 15 14 13 4 10 0 7 6 3 9 2 8 11);
    round!(13 11 7 14 12 1 3 9 5 0 15 4 8 6 2 10);
    round!(6 15 14 9 11 3 0 8 12 2 13 7 1 4 10 5);
    round!(10 2 8 4 7 6 1 5 15 11 9 14 3 12 13 0);

    let [h0, h1, h2, h3, h4, h5, h6, h7] = *state;
    *state = [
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode;

    fn hash(data: &[u8], len: usize) -> Vec<u8> {
        let mut h = Blake2sVar::new(len).unwrap();
        h.update(data);
        let mut out = vec![0u8; len];
        h.finalize_variable(out.as_mut_slice()).unwrap();
        out
    }

    /// RFC 7693, appendix B.
    #[test]
    fn rfc_7693_abc() {
        assert_eq!(
            encode(hash(b"abc", 32).as_slice()),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    /// RFC 7693, appendix E: a hash over hashes of many lengths.
    #[test]
    fn rfc_7693_self_test() {
        fn sequence(len: usize, seed: u32) -> Vec<u8> {
            let mut a = 0xDEAD_4BADu32.wrapping_mul(seed);
            let mut b: u32 = 1;
            let mut out = Vec::new();
            for _ in 0..len {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                out.push((t >> 24) as u8);
            }
            out
        }
        let mut all = Blake2sVar::new(32).unwrap();
        for out_len in [16usize, 20, 28, 32] {
            for in_len in [0usize, 3, 64, 65, 255, 1024] {
                let data = sequence(in_len, in_len as u32);
                all.update(hash(data.as_slice(), out_len).as_slice());
                // The appendix also hashes each input with a key, as its
                // first block. That is outside this module, so do it by hand.
                let key = sequence(out_len, out_len as u32);
                let mut keyed = Blake2sVar::new(out_len).unwrap();
                keyed.state[0] ^= (out_len as u32) << 8;
                let mut first = [0u8; 64];
                first[..out_len].copy_from_slice(key.as_slice());
                keyed.update(&first);
                keyed.update(data.as_slice());
                let mut out = vec![0u8; out_len];
                keyed.finalize_variable(out.as_mut_slice()).unwrap();
                all.update(out.as_slice());
            }
        }
        let mut out = [0u8; 32];
        all.finalize_variable(&mut out).unwrap();
        assert_eq!(
            encode(&out),
            "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"
        );
    }

    #[test]
    fn output_sizes() {
        assert!(Blake2sVar::new(33).is_err());
        let four = Blake2sVar::new(4).unwrap();
        assert_eq!(four.output_size(), 4);
        assert_eq!(
            four.clone().finalize_variable(&mut [0u8; 5]),
            Err(InvalidBufferSize)
        );
        assert_eq!(four.finalize_variable(&mut [0u8; 4]), Ok(()));
    }
}
