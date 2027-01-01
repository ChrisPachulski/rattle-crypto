//! SHA-256 (FIPS 180-4), with the names of the `sha2` crate.

use std::fmt;
use std::ops::Deref;

use crate::hex::write_hex;

/// A finished 32-byte digest or MAC. It dereferences to a slice.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Output([u8; 32]);

impl Output {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for Output {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Output {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Output> for [u8; 32] {
    fn from(output: Output) -> [u8; 32] {
        output.0
    }
}

impl From<[u8; 32]> for Output {
    fn from(bytes: [u8; 32]) -> Output {
        Output(bytes)
    }
}

impl Output {
    fn write(&self, f: &mut fmt::Formatter<'_>, letter: u8) -> fmt::Result {
        let mut text = [0u8; 64];
        write_hex(&self.0, letter, &mut text);
        f.write_str(std::str::from_utf8(&text).unwrap_or(""))
    }
}

impl fmt::LowerHex for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'a')
    }
}

impl fmt::UpperHex for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'A')
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

/// A hash with 64-byte blocks and a 32-byte output.
pub trait Digest: Clone {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn chain_update(self, data: impl AsRef<[u8]>) -> Self;
    fn finalize(self) -> Output;
    fn digest(data: impl AsRef<[u8]>) -> Output;
}

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    /// The start of an unfinished block.
    block: [u8; 64],
    filled: usize,
    /// Bytes hashed so far.
    length: u64,
}

impl Digest for Sha256 {
    fn new() -> Sha256 {
        Sha256 {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            block: [0u8; 64],
            filled: 0,
            length: 0,
        }
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.absorb(data.as_ref());
    }

    fn chain_update(self, data: impl AsRef<[u8]>) -> Sha256 {
        let mut hash = self;
        hash.absorb(data.as_ref());
        hash
    }

    fn finalize(self) -> Output {
        let mut hash = self;
        let bits = hash.length.wrapping_mul(8);
        let filled = hash.filled;
        hash.block[filled] = 0x80;
        for b in hash.block[filled + 1..].iter_mut() {
            *b = 0;
        }
        if filled >= 56 {
            compress(&mut hash.state, &hash.block);
            hash.block = [0u8; 64];
        }
        hash.block[56..].copy_from_slice(&bits.to_be_bytes());
        compress(&mut hash.state, &hash.block);

        let mut out = [0u8; 32];
        for (bytes, word) in out.chunks_exact_mut(4).zip(hash.state.iter()) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        Output(out)
    }

    fn digest(data: impl AsRef<[u8]>) -> Output {
        let mut hash = Sha256::new();
        hash.absorb(data.as_ref());
        hash.finalize()
    }
}

impl Sha256 {
    fn absorb(&mut self, data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);
        let mut rest = data;
        if self.filled > 0 {
            let take = rest.len().min(64 - self.filled);
            self.block[self.filled..self.filled + take].copy_from_slice(&rest[..take]);
            self.filled += take;
            rest = &rest[take..];
            if self.filled < 64 {
                return;
            }
            compress(&mut self.state, &self.block);
            self.filled = 0;
        }
        let whole = rest.len() - rest.len() % 64;
        compress(&mut self.state, &rest[..whole]);
        let tail = &rest[whole..];
        self.block[..tail.len()].copy_from_slice(tail);
        self.filled = tail.len();
    }
}

macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $w:ident, $k:expr) => {{
        let one = $h
            .wrapping_add($e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25))
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add($k)
            .wrapping_add($w);
        let two = ($a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22))
            .wrapping_add(($a & $b) | ($c & ($a | $b)));
        $d = $d.wrapping_add(one);
        $h = one.wrapping_add(two);
    }};
}

macro_rules! extend {
    ($w0:ident, $w1:ident, $w9:ident, $w14:ident) => {
        $w0 = $w0
            .wrapping_add($w1.rotate_right(7) ^ $w1.rotate_right(18) ^ ($w1 >> 3))
            .wrapping_add($w9)
            .wrapping_add($w14.rotate_right(17) ^ $w14.rotate_right(19) ^ ($w14 >> 10));
    };
}

/// Hashes whole blocks; `blocks` is a multiple of 64 bytes long.
///
/// The rounds are written out over named variables, so that no compiler has to
/// prove an index in bounds.
fn compress(state: &mut [u32; 8], blocks: &[u8]) {
    for block in blocks.chunks_exact(64) {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        let mut w0 = word(block, 0);
        let mut w1 = word(block, 4);
        let mut w2 = word(block, 8);
        let mut w3 = word(block, 12);
        let mut w4 = word(block, 16);
        let mut w5 = word(block, 20);
        let mut w6 = word(block, 24);
        let mut w7 = word(block, 28);
        let mut w8 = word(block, 32);
        let mut w9 = word(block, 36);
        let mut w10 = word(block, 40);
        let mut w11 = word(block, 44);
        let mut w12 = word(block, 48);
        let mut w13 = word(block, 52);
        let mut w14 = word(block, 56);
        let mut w15 = word(block, 60);

        macro_rules! sixteen {
            ($k0:expr, $k1:expr, $k2:expr, $k3:expr, $k4:expr, $k5:expr, $k6:expr, $k7:expr, $k8:expr, $k9:expr, $k10:expr, $k11:expr, $k12:expr, $k13:expr, $k14:expr, $k15:expr) => {
                round!(a, b, c, d, e, f, g, h, w0, $k0);
                round!(h, a, b, c, d, e, f, g, w1, $k1);
                round!(g, h, a, b, c, d, e, f, w2, $k2);
                round!(f, g, h, a, b, c, d, e, w3, $k3);
                round!(e, f, g, h, a, b, c, d, w4, $k4);
                round!(d, e, f, g, h, a, b, c, w5, $k5);
                round!(c, d, e, f, g, h, a, b, w6, $k6);
                round!(b, c, d, e, f, g, h, a, w7, $k7);
                round!(a, b, c, d, e, f, g, h, w8, $k8);
                round!(h, a, b, c, d, e, f, g, w9, $k9);
                round!(g, h, a, b, c, d, e, f, w10, $k10);
                round!(f, g, h, a, b, c, d, e, w11, $k11);
                round!(e, f, g, h, a, b, c, d, w12, $k12);
                round!(d, e, f, g, h, a, b, c, w13, $k13);
                round!(c, d, e, f, g, h, a, b, w14, $k14);
                round!(b, c, d, e, f, g, h, a, w15, $k15);
            };
        }
        macro_rules! schedule {
            () => {
                extend!(w0, w1, w9, w14);
                extend!(w1, w2, w10, w15);
                extend!(w2, w3, w11, w0);
                extend!(w3, w4, w12, w1);
                extend!(w4, w5, w13, w2);
                extend!(w5, w6, w14, w3);
                extend!(w6, w7, w15, w4);
                extend!(w7, w8, w0, w5);
                extend!(w8, w9, w1, w6);
                extend!(w9, w10, w2, w7);
                extend!(w10, w11, w3, w8);
                extend!(w11, w12, w4, w9);
                extend!(w12, w13, w5, w10);
                extend!(w13, w14, w6, w11);
                extend!(w14, w15, w7, w12);
                extend!(w15, w0, w8, w13);
            };
        }

        sixteen!(
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174
        );
        schedule!();
        sixteen!(
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967
        );
        schedule!();
        sixteen!(
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070
        );
        schedule!();
        sixteen!(
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2
        );

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

#[inline(always)]
fn word(block: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        format!("{:x}", Sha256::digest(data))
    }

    #[test]
    fn fips_180_4_examples() {
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn a_million_letters_in_uneven_pieces() {
        let mut hash = Sha256::new();
        let piece = [b'a'; 997];
        let mut left: usize = 1_000_000;
        while left > 0 {
            let take = left.min(piece.len());
            hash.update(&piece[..take]);
            left -= take;
        }
        assert_eq!(
            format!("{:x}", hash.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn every_split_gives_the_same_digest() {
        let data: Vec<u8> = (0..200u32).map(|i| (i * 7 % 251) as u8).collect();
        let want = Sha256::digest(&data);
        for at in 0..=data.len() {
            let hash = Sha256::new()
                .chain_update(&data[..at])
                .chain_update(&data[at..]);
            assert_eq!(hash.finalize(), want, "split at {at}");
        }
    }

    #[test]
    fn output_reads_as_a_slice_and_as_hex() {
        let digest = Sha256::digest("abc".to_string());
        let head = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
        assert_eq!(head, 0xba78_16bf_8f01_cfea);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, format!("{digest:x}"));
        assert_eq!(hex.to_uppercase(), format!("{digest:X}"));
        assert_eq!(digest.len(), 32);
    }
}
