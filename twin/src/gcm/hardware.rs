//! AES-256-GCM with the processor's instructions for AES and carry-less multiplication.
//!
//! Not proved: tests compare it with the proved code, with the aes-gcm crate and with published
//! vectors. Only cargo builds have it. `Keys::new` makes a key only where the instructions are, and
//! nothing else here can be reached without one.
//!
//! No table, branch or address depends on a key or a text, and these instructions take the same time
//! for all data. GHASH is computed as POLYVAL over reversed bytes (RFC 8452, appendix A), eight
//! blocks to a reduction. Memory is only read and written as whole `[u8; 16]` blocks of slices, so
//! all `unsafe` is in `load`, `store` and the four calls from code without the instructions.
//! It follows the same kernel in C that this library had, whose sources NOTICE names.

use std::arch::x86_64::*;

const ROUNDS: usize = 14;

/// Blocks that are encrypted together, and hashed with one reduction.
const WIDE: usize = 8;

/// Bytes that are encrypted before they are hashed, so that they are still in the nearest cache.
const PIECE: usize = 4096;

/// The round keys, and the first eight powers of the hash key, the lowest first.
#[derive(Clone)]
pub struct Keys {
    round: [__m128i; ROUNDS + 1],
    powers: [__m128i; WIDE],
}

pub fn available() -> bool {
    is_x86_feature_detected!("avx") && is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq")
}

impl Keys {
    /// None if the processor lacks the instructions.
    pub fn new(key: &[u8; 32]) -> Option<Keys> {
        if !available() {
            return None;
        }
        // SAFETY: the processor has the instructions.
        Some(unsafe { expand(key) })
    }

    /// Encrypts `text` in place and gives its tag. The caller checks the lengths.
    pub fn seal(&self, iv: &[u8; 12], aad: &[u8], text: &mut [u8]) -> [u8; 16] {
        // SAFETY: there are `Keys` only where the processor has the instructions.
        unsafe { seal(self, iv, aad, text) }
    }

    /// The tag of an encrypted `text`.
    pub fn tag(&self, iv: &[u8; 12], aad: &[u8], text: &[u8]) -> [u8; 16] {
        // SAFETY: as in `seal`.
        unsafe { tag(self, iv, aad, text) }
    }

    /// Encrypts or decrypts `text` in place.
    pub fn crypt(&self, iv: &[u8; 12], text: &mut [u8]) {
        // SAFETY: as in `seal`.
        unsafe { crypt(self, first_block(iv), 2, text) }
    }
}

// ---- Blocks

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn load(from: &[u8; 16]) -> __m128i {
    // SAFETY: the reference has 16 bytes to read, and loadu takes any alignment.
    unsafe { _mm_loadu_si128(from.as_ptr().cast()) }
}

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn store(to: &mut [u8; 16], block: __m128i) {
    // SAFETY: the reference has 16 bytes to write, and storeu takes any alignment.
    unsafe { _mm_storeu_si128(to.as_mut_ptr().cast(), block) }
}

/// Fewer than 16 bytes, and zeros after them.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn load_short(from: &[u8]) -> __m128i {
    let mut block = [0u8; 16];
    block[..from.len()].copy_from_slice(from);
    load(&block)
}

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn reversed(x: __m128i) -> __m128i {
    _mm_shuffle_epi8(x, _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
}

// ---- AES-256 (FIPS 197)

/// The next half of the key schedule. `last` has the word that is mixed in, in all four places.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn next_key(key: __m128i, last: __m128i) -> __m128i {
    let key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
    let key = _mm_xor_si128(key, _mm_slli_si128::<8>(key));
    _mm_xor_si128(key, last)
}

/// The two round keys after `a` and `b`.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn next_keys<const CONSTANT: i32>(a: __m128i, b: __m128i) -> (__m128i, __m128i) {
    let even = next_key(a, _mm_shuffle_epi32::<0xff>(_mm_aeskeygenassist_si128::<CONSTANT>(b)));
    let odd = next_key(b, _mm_shuffle_epi32::<0xaa>(_mm_aeskeygenassist_si128::<0>(even)));
    (even, odd)
}

#[target_feature(enable = "avx,aes,pclmulqdq")]
fn expand(key: &[u8; 32]) -> Keys {
    let (halves, _) = key.as_chunks::<16>();
    let (k0, k1) = (load(&halves[0]), load(&halves[1]));
    let (k2, k3) = next_keys::<0x01>(k0, k1);
    let (k4, k5) = next_keys::<0x02>(k2, k3);
    let (k6, k7) = next_keys::<0x04>(k4, k5);
    let (k8, k9) = next_keys::<0x08>(k6, k7);
    let (k10, k11) = next_keys::<0x10>(k8, k9);
    let (k12, k13) = next_keys::<0x20>(k10, k11);
    let (k14, _) = next_keys::<0x40>(k12, k13);
    let round = [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14];
    let hash_key = times_x(reversed(encrypt(&round, _mm_setzero_si128())));
    let mut powers = [hash_key; WIDE];
    for i in 1..WIDE {
        let mut product = Product::zero();
        product.add(powers[i - 1], hash_key);
        powers[i] = product.reduced();
    }
    Keys { round, powers }
}

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn encrypt(round: &[__m128i; ROUNDS + 1], block: __m128i) -> __m128i {
    let mut block = _mm_xor_si128(block, round[0]);
    for key in &round[1..ROUNDS] {
        block = _mm_aesenc_si128(block, *key);
    }
    _mm_aesenclast_si128(block, round[ROUNDS])
}

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn encrypt_wide(round: &[__m128i; ROUNDS + 1], mut blocks: [__m128i; WIDE]) -> [__m128i; WIDE] {
    for block in &mut blocks {
        *block = _mm_xor_si128(*block, round[0]);
    }
    for key in &round[1..ROUNDS] {
        for block in &mut blocks {
            *block = _mm_aesenc_si128(*block, *key);
        }
    }
    for block in &mut blocks {
        *block = _mm_aesenclast_si128(*block, round[ROUNDS]);
    }
    blocks
}

// ---- Counter mode (SP 800-38D, 6.5)

/// The IV, before a counter of 0.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn first_block(iv: &[u8; 12]) -> __m128i {
    load_short(iv)
}

#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn counted(iv: __m128i, counter: u32) -> __m128i {
    _mm_insert_epi32::<3>(iv, counter.swap_bytes() as i32)
}

/// Adds the key stream from `counter` on to `text`. The counter wraps in its 32 bits, as the
/// standard's does; within the limit on a text's length it never gets there.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn crypt(keys: &Keys, iv: __m128i, counter: u32, text: &mut [u8]) {
    let mut counter = counter;
    let (blocks, tail) = text.as_chunks_mut::<16>();
    let (wides, singles) = blocks.as_chunks_mut::<WIDE>();
    for wide in wides {
        let mut stream = [iv; WIDE];
        for (i, block) in stream.iter_mut().enumerate() {
            *block = counted(iv, counter.wrapping_add(i as u32));
        }
        let stream = encrypt_wide(&keys.round, stream);
        for (bytes, mask) in wide.iter_mut().zip(stream) {
            store(bytes, _mm_xor_si128(load(bytes), mask));
        }
        counter = counter.wrapping_add(WIDE as u32);
    }
    for bytes in singles {
        store(bytes, _mm_xor_si128(load(bytes), encrypt(&keys.round, counted(iv, counter))));
        counter = counter.wrapping_add(1);
    }
    if !tail.is_empty() {
        let mut stream = [0u8; 16];
        store(&mut stream, encrypt(&keys.round, counted(iv, counter)));
        for (byte, mask) in tail.iter_mut().zip(stream) {
            *byte ^= mask;
        }
    }
}

// ---- GHASH (SP 800-38D, 6.4)

/// x^127 + x^126 + x^121 + 1, which x^128 is congruent to.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn polynomial() -> __m128i {
    _mm_set_epi64x(0xc200_0000_0000_0000u64 as i64, 1)
}

/// The product with x, which makes up for the reversed bits.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn times_x(h: __m128i) -> __m128i {
    let over = _mm_shuffle_epi32::<0xff>(_mm_srai_epi32::<31>(h));
    let carries = _mm_slli_si128::<4>(_mm_srli_epi32::<31>(h));
    let doubled = _mm_or_si128(_mm_slli_epi32::<1>(h), carries);
    _mm_xor_si128(doubled, _mm_and_si128(over, polynomial()))
}

/// A sum of products of 256 bits, whose middle isn't added to its halves yet.
struct Product {
    low: __m128i,
    middle: __m128i,
    high: __m128i,
}

impl Product {
    #[inline]
    #[target_feature(enable = "avx,aes,pclmulqdq")]
    fn zero() -> Product {
        let zero = _mm_setzero_si128();
        Product { low: zero, middle: zero, high: zero }
    }

    #[inline]
    #[target_feature(enable = "avx,aes,pclmulqdq")]
    fn add(&mut self, a: __m128i, b: __m128i) {
        self.low = _mm_xor_si128(self.low, _mm_clmulepi64_si128::<0x00>(a, b));
        self.high = _mm_xor_si128(self.high, _mm_clmulepi64_si128::<0x11>(a, b));
        self.middle = _mm_xor_si128(self.middle, _mm_clmulepi64_si128::<0x10>(a, b));
        self.middle = _mm_xor_si128(self.middle, _mm_clmulepi64_si128::<0x01>(a, b));
    }

    /// The sum over x^128, modulo x^128 + x^127 + x^126 + x^121 + 1.
    #[inline]
    #[target_feature(enable = "avx,aes,pclmulqdq")]
    fn reduced(&self) -> __m128i {
        let low = _mm_xor_si128(self.low, _mm_slli_si128::<8>(self.middle));
        let high = _mm_xor_si128(self.high, _mm_srli_si128::<8>(self.middle));
        let low = _mm_xor_si128(_mm_shuffle_epi32::<78>(low), _mm_clmulepi64_si128::<0x10>(low, polynomial()));
        let low = _mm_xor_si128(_mm_shuffle_epi32::<78>(low), _mm_clmulepi64_si128::<0x10>(low, polynomial()));
        _mm_xor_si128(high, low)
    }
}

/// Goes on from `sum` with `data`, and zeros up to the end of its last block.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn hash(powers: &[__m128i; WIDE], sum: __m128i, data: &[u8]) -> __m128i {
    let mut sum = sum;
    let (blocks, tail) = data.as_chunks::<16>();
    let (wides, singles) = blocks.as_chunks::<WIDE>();
    for wide in wides {
        let mut product = Product::zero();
        product.add(_mm_xor_si128(sum, reversed(load(&wide[0]))), powers[WIDE - 1]);
        for i in 1..WIDE {
            product.add(reversed(load(&wide[i])), powers[WIDE - 1 - i]);
        }
        sum = product.reduced();
    }
    // At most seven blocks and a short one, which share a reduction too.
    let count = singles.len() + usize::from(!tail.is_empty());
    if count == 0 {
        return sum;
    }
    let mut product = Product::zero();
    for (i, bytes) in singles.iter().enumerate() {
        product.add(_mm_xor_si128(sum, reversed(load(bytes))), powers[count - 1 - i]);
        sum = _mm_setzero_si128();
    }
    if !tail.is_empty() {
        product.add(_mm_xor_si128(sum, reversed(load_short(tail))), powers[0]);
    }
    product.reduced()
}

/// The tag, once the associated data and the text are in `sum`.
#[inline]
#[target_feature(enable = "avx,aes,pclmulqdq")]
fn finish(keys: &Keys, iv: __m128i, sum: __m128i, aad: usize, text: usize) -> [u8; 16] {
    let bits = _mm_set_epi64x((aad as u64 * 8) as i64, (text as u64 * 8) as i64);
    let mut product = Product::zero();
    product.add(_mm_xor_si128(sum, bits), keys.powers[0]);
    let mut tag = [0u8; 16];
    store(&mut tag, _mm_xor_si128(reversed(product.reduced()), encrypt(&keys.round, counted(iv, 1))));
    tag
}

#[target_feature(enable = "avx,aes,pclmulqdq")]
fn seal(keys: &Keys, iv: &[u8; 12], aad: &[u8], text: &mut [u8]) -> [u8; 16] {
    let iv = first_block(iv);
    let mut sum = hash(&keys.powers, _mm_setzero_si128(), aad);
    let mut counter = 2u32;
    for piece in text.chunks_mut(PIECE) {
        crypt(keys, iv, counter, piece);
        sum = hash(&keys.powers, sum, piece);
        counter = counter.wrapping_add((PIECE / 16) as u32);
    }
    finish(keys, iv, sum, aad.len(), text.len())
}

#[target_feature(enable = "avx,aes,pclmulqdq")]
fn tag(keys: &Keys, iv: &[u8; 12], aad: &[u8], text: &[u8]) -> [u8; 16] {
    let sum = hash(&keys.powers, _mm_setzero_si128(), aad);
    let sum = hash(&keys.powers, sum, text);
    finish(keys, first_block(iv), sum, aad.len(), text.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(block: __m128i) -> [u8; 16] {
        let mut out = [0u8; 16];
        // SAFETY: each test asks `available` first, through `Keys::new`.
        unsafe { store(&mut out, block) };
        out
    }

    /// FIPS 197, C.3.
    #[test]
    fn one_block() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let text: [u8; 16] = std::array::from_fn(|i| i as u8 * 0x11);
        let Some(keys) = Keys::new(&key) else { return };
        // SAFETY: there are keys.
        let sealed = unsafe { encrypt(&keys.round, load(&text)) };
        assert_eq!(u128::from_be_bytes(bytes(sealed)), 0x8ea2b7ca516745bfeafc49904b496089);
    }

    /// The counter wraps in its own 32 bits and leaves the IV alone, wherever in eight blocks.
    #[test]
    fn counter_wraps() {
        let Some(keys) = Keys::new(&[7; 32]) else { return };
        for before in 0..20u32 {
            let start = 0u32.wrapping_sub(before);
            let mut text = vec![0u8; 20 * 16 + 5];
            // SAFETY: there are keys.
            unsafe { crypt(&keys, first_block(&[0xff; 12]), start, &mut text) };
            for (i, got) in text.chunks(16).enumerate() {
                let mut block = [0xffu8; 16];
                block[12..].copy_from_slice(&start.wrapping_add(i as u32).to_be_bytes());
                // SAFETY: there are keys.
                let want = bytes(unsafe { encrypt(&keys.round, load(&block)) });
                assert_eq!(got, &want[..got.len()], "{before} before the wrap, block {i}");
            }
        }
    }

    /// The product of SP 800-38D, 6.3, bit by bit.
    fn multiply(x: u128, y: u128) -> u128 {
        let (mut z, mut v) = (0u128, y);
        for i in 0..128 {
            if x >> (127 - i) & 1 == 1 {
                z ^= v;
            }
            v = if v & 1 == 1 { v >> 1 ^ 0xe1 << 120 } else { v >> 1 };
        }
        z
    }

    /// GHASH of every length up to 300 is the standard's sum.
    #[test]
    fn hashes_as_the_standard_says() {
        let Some(keys) = Keys::new(&[9; 32]) else { return };
        // SAFETY: there are keys.
        let h = u128::from_be_bytes(bytes(unsafe { encrypt(&keys.round, _mm_setzero_si128()) }));
        let data: Vec<u8> = (0..300u32).map(|i| (i * i * 31 + 7 * i + 0x80) as u8).collect();
        for length in 0..=data.len() {
            let mut want = 0u128;
            for piece in data[..length].chunks(16) {
                let mut block = [0u8; 16];
                block[..piece.len()].copy_from_slice(piece);
                want = multiply(want ^ u128::from_be_bytes(block), h);
            }
            // SAFETY: there are keys.
            let got = unsafe { reversed(hash(&keys.powers, _mm_setzero_si128(), &data[..length])) };
            assert_eq!(u128::from_be_bytes(bytes(got)), want, "{length} bytes");
        }
    }
}
