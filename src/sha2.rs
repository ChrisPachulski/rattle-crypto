//! SHA-256 (FIPS 180-4), with the names of the `sha2` crate. `proved/sha256` computes it.

use std::fmt;
use std::ops::Deref;

use rattle_crypto_core::sha256;

use crate::hex::write_hex;
use crate::hmac::{HmacSha256, Keyed};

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
    /// What `Hmac` and `Hkdf` run for this hash.
    #[doc(hidden)]
    type Keyed: Keyed;

    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn chain_update(self, data: impl AsRef<[u8]>) -> Self;
    fn finalize(self) -> Output;
    fn digest(data: impl AsRef<[u8]>) -> Output;
}

#[derive(Clone)]
pub struct Sha256(sha256::Sha256);

impl Digest for Sha256 {
    type Keyed = HmacSha256;

    fn new() -> Sha256 {
        Sha256(sha256::Sha256::new())
    }

    fn update(&mut self, data: impl AsRef<[u8]>) {
        self.0.update(data.as_ref());
    }

    fn chain_update(self, data: impl AsRef<[u8]>) -> Sha256 {
        let mut hash = self;
        hash.0.update(data.as_ref());
        hash
    }

    fn finalize(self) -> Output {
        Output(self.0.finalize())
    }

    fn digest(data: impl AsRef<[u8]>) -> Output {
        Output(sha256::sha256(data.as_ref()))
    }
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
