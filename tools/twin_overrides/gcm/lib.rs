//! AES-256-GCM for cargo: with the processor's instructions (`hardware`, tested) where it has them,
//! and else the copy of the proved code (`proved`). Both give the same results.

#[cfg(target_arch = "x86_64")]
mod hardware;
mod proved;

/// The longest text, 2^36 - 32 bytes (SP 800-38D, 5.2.1.1).
#[cfg(target_arch = "x86_64")]
const MAX_TEXT: usize = 68719476704;

/// The longest AAD, 2^61 - 1 bytes.
#[cfg(target_arch = "x86_64")]
const MAX_AAD: usize = 2305843009213693951;

/// An AES-256-GCM key, expanded.
#[derive(Clone)]
pub struct Aes256Gcm {
    cipher: Cipher,
}

#[derive(Clone)]
enum Cipher {
    #[cfg(target_arch = "x86_64")]
    Hardware(hardware::Keys),
    Proved(proved::Aes256Gcm),
}

impl Aes256Gcm {
    /// Expands `key`.
    pub fn new(key: &[u8; 32]) -> Aes256Gcm {
        #[cfg(target_arch = "x86_64")]
        if let Some(keys) = hardware::Keys::new(key) {
            return Aes256Gcm { cipher: Cipher::Hardware(keys) };
        }
        Aes256Gcm::portable(key)
    }

    /// As `new`, for the code that runs on any processor.
    pub fn portable(key: &[u8; 32]) -> Aes256Gcm {
        Aes256Gcm { cipher: Cipher::Proved(proved::Aes256Gcm::new(key)) }
    }

    /// Encrypts `text` in place and gives the tag, or gives `None` and leaves `text` alone if it
    /// is longer than 2^36 - 32 bytes or `aad` than 2^61 - 1. Never use an `iv` twice with a key.
    pub fn seal_in_place(&self, iv: &[u8; 12], aad: &[u8], text: &mut [u8]) -> Option<[u8; 16]> {
        match &self.cipher {
            #[cfg(target_arch = "x86_64")]
            Cipher::Hardware(keys) => {
                if text.len() > MAX_TEXT || aad.len() > MAX_AAD {
                    return None;
                }
                Some(keys.seal(iv, aad, text))
            }
            Cipher::Proved(key) => key.seal_in_place(iv, aad, text),
        }
    }

    /// Decrypts `text` in place and gives `true` if `tag` is the one for this key, `iv`, `aad` and
    /// `text`. Else gives `false` and leaves `text` alone. Nothing is decrypted before the check,
    /// which reads the whole tag.
    pub fn open_in_place(&self, iv: &[u8; 12], aad: &[u8], text: &mut [u8], tag: &[u8]) -> bool {
        match &self.cipher {
            #[cfg(target_arch = "x86_64")]
            Cipher::Hardware(keys) => {
                if tag.len() != 16 || text.len() > MAX_TEXT || aad.len() > MAX_AAD {
                    return false;
                }
                if crate::ct::eq(&keys.tag(iv, aad, text), tag) == 0 {
                    return false;
                }
                keys.crypt(iv, text);
                true
            }
            Cipher::Proved(key) => key.open_in_place(iv, aad, text, tag),
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    /// Else the tests of `new` would test the proved code twice.
    #[test]
    fn instructions_are_used_where_they_are() {
        let hardware = |cipher: &Aes256Gcm| matches!(cipher.cipher, Cipher::Hardware(_));
        assert_eq!(hardware(&Aes256Gcm::new(&[1; 32])), hardware::available());
        assert!(!hardware(&Aes256Gcm::portable(&[1; 32])));
    }
}
