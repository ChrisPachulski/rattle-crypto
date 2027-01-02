// Made by tools/make_twin.py from proved/gcm/src/lib.rt: change that file, not this one.
//! AES-256-GCM (NIST SP 800-38D) with a 96-bit IV and a 128-bit tag, on a text in place.
//!
//! The cipher is `//proved/aead`, which has no table and no branch or index that depends on a
//! secret, as far as its source shows. This crate gives it an interface that works in place, and
//! keeps the limit on the AAD, which `//proved/aead` leaves out. The contracts are over its
//! definition of AES-256-GCM, `aes_gcm` in `proved/aead/specs/Algorithms.antt`. Timing is not
//! proved. Nothing is wiped.

use crate::aead::Aead;

/// The longest text, 2^36 - 32 bytes (§5.2.1.1: len(P) ≤ 2^39 - 256 bits).
const MAX_TEXT: usize = 68719476704;

/// The longest AAD, 2^61 - 1 bytes (§5.2.1.1: len(A) ≤ 2^64 - 1 bits).
const MAX_AAD: usize = 2305843009213693951;

/// An AES-256-GCM key, expanded. Clauses see the key.
pub struct Aes256Gcm {
    state: crate::aead::Aes256Gcm,
}

impl Clone for Aes256Gcm {

    fn clone(&self) -> Self {
        Aes256Gcm { state: self.state.clone() }
    }
}

impl Aes256Gcm {
    /// Expands `key`.
    pub fn new(key: &[u8; 32]) -> Aes256Gcm
    {
        Aes256Gcm { state: crate::aead::Aes256Gcm::new(key) }
    }

    /// As `new`. The copy for cargo has another cipher in `new`, and never in this one.
    pub fn portable(key: &[u8; 32]) -> Aes256Gcm
    {
        Aes256Gcm::new(key)
    }

    /// Encrypts `text` in place and gives the tag, or gives `None` and leaves `text` alone if it
    /// is longer than 2^36 - 32 bytes or `aad` than 2^61 - 1. Never use an `iv` twice with a key.
    pub fn seal_in_place(&self, iv: &[u8; 12], aad: &[u8], text: &mut [u8]) -> Option<[u8; 16]>
    {
        let n = text.len();
        if n > MAX_TEXT || aad.len() > MAX_AAD {
            return None;
        }
        let sealed = match self.state.seal(iv, aad, text) {
            Ok(sealed) => sealed,
            Err(_) => return None,
        };
        let whole = sealed.as_slice();
        text.copy_from_slice(&whole[..n]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&whole[n..]);
        Some(tag)
    }

    /// Decrypts `text` in place and gives `true` if `tag` is the one for this key, `iv`, `aad` and
    /// `text`. Else gives `false` and leaves `text` alone. Nothing is decrypted before the check.
    pub fn open_in_place(&self, iv: &[u8; 12], aad: &[u8], text: &mut [u8], tag: &[u8]) -> bool
    {
        if tag.len() != 16 || text.len() > MAX_TEXT || aad.len() > MAX_AAD {
            return false;
        }
        let mut sealed = text.to_vec();
        sealed.extend_from_slice(tag);
        match self.state.open(iv, aad, sealed.as_slice()) {
            Ok(plain) => {
                text.copy_from_slice(plain.as_slice());
                true
            }
            Err(_) => false,
        }
    }
}
