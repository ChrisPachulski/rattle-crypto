// Made by tools/make_twin.py from proved/aead/src/chacha20_poly1305.rt: change that file, not this one.


use crate::aead::aead::{NONCE_LEN, TAG_LEN};
use crate::aead::chacha20;
use crate::aead::construction::{Authenticator, Construction, BATCH_BLOCKS};
use crate::aead::poly1305::Poly1305;
use crate::aead::words::{join_words, read_words};

/// ChaCha20-Poly1305 of RFC 8439, section 2.8, with a key of 32 bytes.
///
/// One nonce encrypts at most 274,877,906,880 bytes. The state holds the key, so it has no `Debug`, no
/// comparison, and no `Hash`.
pub struct ChaCha20Poly1305 {
    /// The key as little-endian words.
    key: [u32; 8],
}

impl Clone for ChaCha20Poly1305 {

    fn clone(&self) -> Self {
        ChaCha20Poly1305 { key: self.key }
    }
}

impl ChaCha20Poly1305 {
    pub(crate) fn from_key(key: &[u8; 32]) -> Self
    {
        ChaCha20Poly1305 { key: read_words(key) }
    }

    /// Block `counter` of the key stream, 64 bytes, as numbers in little-endian order.
    fn block(&self, nonce: &[u8; NONCE_LEN], counter: u32) -> [u128; BATCH_BLOCKS]
    {
        let words = chacha20::block(&self.key, counter, &read_words(nonce));
        let (numbers, _) = words.as_chunks::<4>();
        std::array::from_fn(|index| join_words(numbers[index]))
    }
}

impl Construction for ChaCha20Poly1305 {

    /// 2^32 - 1 blocks of 64 bytes: block 0 is the key of the tag.
    fn max_plaintext_len() -> u64 {
        274_877_906_880
    }

    fn key_stream(&self, nonce: &[u8; NONCE_LEN], batch: u32) -> [u128; BATCH_BLOCKS] {
        self.block(nonce, batch.wrapping_add(1))
    }

    fn tag(&self, nonce: &[u8; NONCE_LEN], associated_data: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let one_time_key = self.block(nonce, 0);
        let mut authenticator = Poly1305::new(one_time_key[0], one_time_key[1]);
        let lengths = associated_data.len() as u128 | (ciphertext.len() as u128) << 64;
        authenticator.absorb_message(associated_data, ciphertext, &lengths.to_le_bytes());
        authenticator.finish().to_le_bytes()
    }
}
