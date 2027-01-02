// Made by tools/make_twin.py from proved/aead/src/gcm.rt: change that file, not this one.
// Changed for rattle-crypto, 2026-12-31: the package is named crypto_aead here. 2027-01-01: sixteen blocks of key stream at once, and sixteen blocks of GHASH to one reduction.

//! AES in Galois/Counter Mode, NIST SP 800-38D, over both key sizes, for nonces of 96 bits and tags of 128.

use crate::aead::aead::{NONCE_LEN, TAG_LEN};
use crate::aead::aes::Aes;
use crate::aead::construction::{xor_block, Authenticator, Construction, BATCH_BLOCKS, BATCH_LEN, BLOCK_LEN};
use crate::aead::ghash::Ghash;
use crate::aead::powers::Powers;
use crate::aead::words::{join_words, read_words};

/// The blocks of key stream made at once for a longer message.
const WIDE_BLOCKS: usize = 16;

/// The bytes of key stream made at once for a longer message.
const WIDE_LEN: usize = WIDE_BLOCKS * BLOCK_LEN;

/// AES-128-GCM of NIST SP 800-38D, with a key of 16 bytes.
///
/// One nonce encrypts at most 68,719,476,704 bytes. The state is derived from the key, so it has no `Debug`, no
/// comparison, and no `Hash`.
pub type Aes128Gcm = Gcm<16, 11>;

/// AES-256-GCM of NIST SP 800-38D, with a key of 32 bytes.
///
/// One nonce encrypts at most 68,719,476,704 bytes. The state is derived from the key, so it has no `Debug`, no
/// comparison, and no `Hash`.
pub type Aes256Gcm = Gcm<32, 15>;

/// GCM over AES with a key of `KEY_LEN` bytes, which `Aes` expands to `ROUND_KEYS` round keys. The package exports
/// its two aliases and not this type, so no caller names another pair.
pub struct Gcm<const KEY_LEN: usize, const ROUND_KEYS: usize> {
    cipher: Aes<KEY_LEN, ROUND_KEYS>,
    /// GHASH under the hash subkey of the cipher, before its first block.
    ghash: Ghash,
    /// The powers of that subkey.
    powers: Powers,
}

impl<const KEY_LEN: usize, const ROUND_KEYS: usize> Clone for Gcm<KEY_LEN, ROUND_KEYS> {

    fn clone(&self) -> Self {
        Gcm { cipher: self.cipher.clone(), ghash: self.ghash.clone(), powers: self.powers.clone() }
    }
}

impl<const KEY_LEN: usize, const ROUND_KEYS: usize> Gcm<KEY_LEN, ROUND_KEYS> {
    pub(crate) fn from_key(key: &[u8; KEY_LEN]) -> Self
    {
        let cipher = Aes::new(key);
        let subkey = cipher.encrypt(&[0; BATCH_BLOCKS])[0].swap_bytes();
        let ghash = Ghash::new(subkey);
        let powers = Powers::new(&ghash, subkey);
        Gcm { cipher, ghash, powers }
    }

    /// The encrypted counter blocks of `nonce` from `counter` on: the nonce, and then the counter in big-endian
    /// order.
    fn encrypt_counters(&self, nonce: &[u8; NONCE_LEN], counter: u32) -> [u128; BATCH_BLOCKS]
    {
        let [first, second, third] = read_words(nonce);
        self.cipher.encrypt(&std::array::from_fn(|index| {
            join_words([first, second, third, counter.wrapping_add(index as u32).swap_bytes()])
        }))
    }

    /// The same for sixteen counters.
    fn encrypt_wide_counters(&self, nonce: &[u8; NONCE_LEN], counter: u32) -> [u128; WIDE_BLOCKS]
    {
        let [first, second, third] = read_words(nonce);
        self.cipher.encrypt_wide(&std::array::from_fn(|index| {
            join_words([first, second, third, counter.wrapping_add(index as u32).swap_bytes()])
        }))
    }

    /// The key stream for the `WIDE_LEN` bytes of a message from `WIDE_LEN * batch` on.
    fn wide_key_stream(&self, nonce: &[u8; NONCE_LEN], batch: u32) -> [u128; WIDE_BLOCKS]
    {
        self.encrypt_wide_counters(nonce, batch.wrapping_mul(WIDE_BLOCKS as u32).wrapping_add(2))
    }

    /// What `length` bytes of a message need of that key stream. A few bytes need no more than four blocks, which
    /// take less time.
    fn needed_key_stream(&self, nonce: &[u8; NONCE_LEN], batch: u32, length: usize) -> [u128; WIDE_BLOCKS]
    {
        if length > BATCH_LEN {
            return self.wide_key_stream(nonce, batch);
        }
        let first = self.key_stream(nonce, batch * 4);
        [first[0], first[1], first[2], first[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }
}

impl<const KEY_LEN: usize, const ROUND_KEYS: usize> Construction for Gcm<KEY_LEN, ROUND_KEYS> {

    /// 2^32 - 2 blocks of 16 bytes: the first counter block masks the tag, and the counter of 32 bits must not
    /// come back to it.
    fn max_plaintext_len() -> u64 {
        68_719_476_704
    }

    fn key_stream(&self, nonce: &[u8; NONCE_LEN], batch: u32) -> [u128; BATCH_BLOCKS] {
        self.encrypt_counters(nonce, batch.wrapping_mul(BATCH_BLOCKS as u32).wrapping_add(2))
    }

    /// Sixteen blocks of key stream at a time.
    fn apply_key_stream(&self, nonce: &[u8; NONCE_LEN], message: &mut [u8]) {
        for (batch, bytes) in message.chunks_mut(WIDE_LEN).enumerate() {
            let key_stream = self.needed_key_stream(nonce, batch as u32, bytes.len());
            for (index, block) in bytes.chunks_mut(BLOCK_LEN).enumerate() {
                xor_block(block, key_stream[index]);
            }
        }
    }

    fn tag(&self, nonce: &[u8; NONCE_LEN], associated_data: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut ghash = self.ghash.clone();
        let lengths = (associated_data.len() as u128 * 8) << 64 | ciphertext.len() as u128 * 8;
        ghash.absorb_shared(&self.powers, associated_data);
        ghash.absorb_shared(&self.powers, ciphertext);
        ghash.absorb(&lengths.to_be_bytes());
        let mask = self.encrypt_counters(nonce, 1)[0].swap_bytes();
        (ghash.finish() ^ mask).to_be_bytes()
    }
}
