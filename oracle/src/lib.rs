//! Helpers for the comparisons in tests/.

/// SplitMix64. Each test seeds its own and prints the seed.
pub struct Prng(u64);

impl Prng {
    pub fn new(seed: u64) -> Prng {
        Prng(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`.
    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// Bytes of a length below `bound`.
    pub fn some_bytes(&mut self, bound: usize) -> Vec<u8> {
        let len = self.below(bound);
        self.bytes(len)
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).try_into().unwrap()
    }

    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    /// Changes, inserts, drops or appends one of `from` in `text`.
    pub fn mutate(&mut self, text: &mut Vec<u8>, from: &[u8]) {
        let at = self.below(text.len() + 1);
        let symbol = self.pick(from);
        match self.below(4) {
            0 if at < text.len() => text[at] = symbol,
            1 if at < text.len() => {
                text.remove(at);
            }
            2 => text.insert(at, symbol),
            _ => text.push(symbol),
        }
    }
}

/// Reports what a test compared.
pub fn compared(what: &str, cases: usize, seed: u64) {
    assert!(cases > 0, "{what}: nothing compared");
    println!("COMPARED {what}: {cases} cases, seed {seed:#x}");
}
