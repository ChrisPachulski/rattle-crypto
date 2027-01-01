// Made by tools/make_twin.py from proved/mac/src/lib.rt: change that file, not this one.
//! HMAC-SHA-256 (RFC 2104) and HKDF-SHA-256 (RFC 5869), proved to compute the definitions in
//! `//proved/fips180`.
//!
//! The limits in the contracts are those of SHA-256, which hashes messages of fewer than 2^64 bits.
//! No branch and no index comes from a key or a message, but only from their lengths. That is not
//! proved, and nothing here proves what a compiler makes of it.

use crate::sha256::{Sha256, sha256};

/// An HMAC-SHA-256 computation that takes its message in pieces. `specs.Keyed mac key m` says that
/// `mac` has the key `key` and has taken the message `m`. A copy of one without a message yet saves
/// hashing the key again.
#[derive(Clone, Copy)]
pub struct HmacSha256 {
    /// The hash of the key with 0x36 in each byte, and then the message.
    inner: Sha256,
    /// The hash of the key with 0x5c in each byte.
    outer: Sha256,
}

impl HmacSha256 {
    /// Takes a key of any length.
    pub fn new(key: &[u8]) -> HmacSha256
    {
        let block = key_block(key);
        let mut inner = Sha256::new();
        inner.update(&masked(block, 0x36));
        let mut outer = Sha256::new();
        outer.update(&masked(block, 0x5c));
        HmacSha256 { inner, outer }
    }

    /// Takes the next piece of the message.
    pub fn update(&mut self, data: &[u8])
    {
        self.inner.update(data);
    }

    /// The MAC. Compare it with `crate::ct::eq`.
    pub fn finalize(self) -> [u8; 32]
    {
        let tag = self.inner.finalize();
        let mut outer = self.outer;
        outer.update(&tag);
        outer.finalize()
    }
}

/// The key as one block: hashed if it is longer, and then padded with zeros.
fn key_block(key: &[u8]) -> [u8; 64]
{
    let mut block = [0u8; 64];
    if key.len() <= 64 {
        block[..key.len()].copy_from_slice(key);
    } else {
        block[..32].copy_from_slice(&sha256(key));
    }
    block
}

/// Each byte of `block`, exclusive-or `mask`.
fn masked(block: [u8; 64], mask: u8) -> [u8; 64]
{
    let mut out = [0u8; 64];
    for i in 0usize..64 {
        out[i] = mask ^ block[i];
    }
    out
}

/// HKDF-Extract, RFC 5869 §2.2: the pseudorandom key. With an empty salt it is what the RFC says
/// for no salt.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32]
{
    let mut mac = HmacSha256::new(salt);
    mac.update(ikm);
    mac.finalize()
}

/// HKDF-Expand, RFC 5869 §2.3: fills `okm` and returns true. If `okm` is longer than the
/// 255 * 32 bytes that the RFC allows, it returns false and leaves `okm` alone. The RFC wants a
/// `prk` of at least 32 bytes, which this doesn't check.
pub fn hkdf_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> bool
{
    hkdf_expand_from(&HmacSha256::new(prk), info, okm)
}

/// `hkdf_expand` from `HmacSha256::new(prk)`, which the caller may keep for more calls.
pub fn hkdf_expand_from(mac: &HmacSha256, info: &[u8], okm: &mut [u8]) -> bool
{
    let len = okm.len();
    if len > 255 * 32 {
        return false;
    }
    let count = (len + 31) / 32;
    // T(i), of which T(0) has no bytes.
    let mut last = [0u8; 32];
    let mut have: usize = 0;
    for i in 0usize..count {
        last = output_block(mac, &last[..have], info, (i + 1) as u8);
        have = 32;
        let start = 32 * i;
        let end = if len - start < 32 { len } else { start + 32 };
        okm[start..end].copy_from_slice(&last[..end - start]);
    }
    true
}

/// T(`number`) from the block before it.
fn output_block(mac: &HmacSha256, before: &[u8], info: &[u8], number: u8) -> [u8; 32]
{
    let mut mac = *mac;
    mac.update(before);
    mac.update(info);
    mac.update(&[number]);
    mac.finalize()
}
