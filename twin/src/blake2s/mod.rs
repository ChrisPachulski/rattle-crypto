// Made by tools/make_twin.py from proved/blake2s/src/lib.rt: change that file, not this one.
//! BLAKE2s without a key (RFC 7693), proved to compute the definition in `//proved/rfc7693`.
//!
//! No branch and no memory index depends on a byte of the message, as far as this source shows.
//! Nothing is proved about timing.

mod compress;
mod hash;
mod lanes;

pub use hash::{blake2s256, Blake2s};
