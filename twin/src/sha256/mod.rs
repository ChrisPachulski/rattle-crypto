// Made by tools/make_twin.py from proved/sha256/src/lib.rt: change that file, not this one.
//! SHA-256 (FIPS 180-4), proved to compute the definition in `//proved/fips180`.

mod compress;
mod stream;

/// A SHA-256 computation that takes its message in pieces. `specs.Absorbed s m` says that `s` has
/// taken the message `m`.
#[derive(Clone, Copy)]
pub struct Sha256 {
    state: [u32; 8],
    /// The start of an unfinished block.
    block: [u8; 64],
    filled: usize,
    /// The bytes so far, modulo 2^64.
    length: u64,
}

impl Sha256 {
    /// The state before any message.
    pub fn new() -> Sha256
    {
        Sha256 { state: compress::INITIAL, block: [0u8; 64], filled: 0, length: 0 }
    }

    /// Takes the next piece of the message.
    pub fn update(&mut self, data: &[u8])
    {
        self.length = self.length.wrapping_add(data.len() as u64);
        self.filled = stream::absorb(&mut self.state, &mut self.block, self.filled, data);
    }

    /// The hash of the message. FIPS 180-4 hashes messages of fewer than 2^64 bits.
    pub fn finalize(self) -> [u8; 32]
    {
        stream::finish(self.state, &self.block, self.filled, self.length)
    }
}

/// SHA-256 of `data`. FIPS 180-4 hashes messages of fewer than 2^64 bits.
pub fn sha256(data: &[u8]) -> [u8; 32]
{
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finalize()
}
