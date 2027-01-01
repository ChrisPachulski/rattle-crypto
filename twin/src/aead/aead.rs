// Made by tools/make_twin.py from proved/aead/src/aead.rt: change that file, not this one.


use crate::aead::chacha20_poly1305::ChaCha20Poly1305;
use crate::aead::construction;
use crate::aead::error::{MessageTooLong, OpenError};
use crate::aead::gcm::{Aes128Gcm, Aes256Gcm};

/// The length of a nonce in bytes, for every algorithm of the package.
pub const NONCE_LEN: usize = 12;

/// The length of a tag in bytes, for every algorithm of the package.
pub const TAG_LEN: usize = 16;

/// Authenticated encryption with associated data, as a state keyed once for any number of messages.
///
/// `seal` encrypts a plaintext and binds it, with the associated data, to a tag; `open` gives the plaintext back
/// only when the tag holds. The associated data is authenticated and not encrypted, and it is no part of the
/// sealed message: whoever opens it brings the same bytes.
///
/// **A nonce must never seal two messages under one key.** Nothing here can check that, and a repeat breaks the
/// encryption and the authentication; the README of the package says how to choose nonces.
///
/// An implementation holds the key, so it has no `Debug`, no comparison, and no `Hash`.
///
/// An implementation gives its algorithm as `algorithm` and the state of a key as `keyed`, and proves what the three
/// members after them say of its `clone()`. Each method always ends and never panics, which the build holds each
/// implementation to.
pub trait Aead: Clone {
    /// The key, an array of the length the algorithm takes. Its bytes come from a random generator fit for
    /// cryptography or from a key derivation, never from a password.
    type Key;

    // Each contract below is a `spec`, which says in its order: the method never panics, it always ends, and what it
    // gives. For why it is one, see "The verified build" in CONTRIBUTING.md.

    /// A state keyed by `key`.
    fn new(key: &Self::Key) -> Self;

    /// The sealed message: the ciphertext, as long as `plaintext`, and then the tag of `TAG_LEN` bytes.
    ///
    /// `MessageTooLong` answers a plaintext over the limit of the algorithm.
    fn seal(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MessageTooLong>;

    /// The plaintext of `sealed`, the ciphertext and then the tag, as `seal` answers it.
    ///
    /// The tag is checked before anything is decrypted. `OpenError` answers every message that `seal` did not
    /// make under this key, nonce, and associated data, and does not say why.
    fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        associated_data: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, OpenError>;
}

/// Implements `Aead` for each state, given with the length of its key and the algorithm it is keyed for, by the
/// steps of `construction`. An impl for every `Construction` would keep other crates from implementing `Aead`,
/// which stays open to them, as `Digest` of `sha2` is. For the `#[partial]` of each method, whose contract says all the
/// same that it ends, see "The verified build" in CONTRIBUTING.md.
macro_rules! implement_aead {
    ($($state:ident: $key_len:literal),*) => {
        $(
            impl Aead for $state {
                type Key = [u8; $key_len];

                fn new(key: &[u8; $key_len]) -> Self {
                    $state::from_key(key)
                }

                fn seal(
                    &self,
                    nonce: &[u8; NONCE_LEN],
                    associated_data: &[u8],
                    plaintext: &[u8],
                ) -> Result<Vec<u8>, MessageTooLong> {
                    construction::seal(self, nonce, associated_data, plaintext)
                }

                fn open(
                    &self,
                    nonce: &[u8; NONCE_LEN],
                    associated_data: &[u8],
                    sealed: &[u8],
                ) -> Result<Vec<u8>, OpenError> {
                    construction::open(self, nonce, associated_data, sealed)
                }
            }
        )*
    };
}

implement_aead!(
    ChaCha20Poly1305: 32,
    Aes128Gcm: 16,
    Aes256Gcm: 32
);
