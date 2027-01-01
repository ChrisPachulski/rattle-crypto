//! Hashes, MACs, key derivation, authenticated encryption, base64, random bytes
//! and identifiers, with no dependencies.
//!
//! Each module has the name of the crate it replaces, so code switches by
//! changing `use sha2::Sha256` to `use rattle_crypto::sha2::Sha256`.
//!
//! The primitives are in `proved/`, each proved to compute what its standard defines. This crate
//! gives them the names of the usual crates, and adds nothing that computes, apart from
//! `rsa_test_signing`, which is for tests, `rand` and the errors.
//!
//! Nothing here branches on, or indexes a table by, a key, a message or a MAC, as far as the source
//! shows; that isn't proved. `signature` sees only public data.

#![deny(unsafe_code)]

pub mod aes_gcm;
pub mod base64;
pub mod blake2;
pub mod hkdf;
pub mod hmac;
pub mod rand;
pub mod rsa_test_signing;
pub mod sha2;
pub mod signature;
pub mod subtle;
pub mod ulid;
pub mod uuid;

mod bignum;
mod hex;
#[cfg(test)]
mod test_keys;
