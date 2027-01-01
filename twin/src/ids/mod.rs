// Made by tools/make_twin.py from proved/ids/src/lib.rt: change that file, not this one.
//! Text forms of bytes: hex digits, UUIDs and ULIDs, proved against the definitions in `specs/`.
//!
//! The parsers branch on the text that they read, so don't parse secrets with them.

pub mod hex;
pub mod ulid;
pub mod uuid;
