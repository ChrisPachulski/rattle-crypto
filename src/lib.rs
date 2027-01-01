//! Hashes, MACs, key derivation, authenticated encryption, base64, random bytes
//! and identifiers, with no dependencies.
//!
//! Each module has the name of the crate it replaces, so code switches by
//! changing `use sha2::Sha256` to `use rattle_crypto::sha2::Sha256`.
//!
//! Nothing here branches on, or indexes a table by, a key, a message or a MAC:
//! AES is bitsliced, GHASH multiplies integers, and base64 computes its symbols.
//! Where the processor has instructions for AES and GHASH, `kernels` calls C that
//! uses them, with the same results.
//! The two RSA modules are the exception. `signature` sees only public data, and
//! `rsa_test_signing` is for tests.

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

mod aes;
mod bignum;
mod ghash;
mod hex;
#[cfg(test)]
mod test_keys;
mod kernels;

// Links the C for `kernels`. Rattle links it through BUILD.bazel.
#[cfg(feature = "cargo")]
use rattle_crypto_link as _;
