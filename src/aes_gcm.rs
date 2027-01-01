//! AES-256-GCM (NIST SP 800-38D) with 96-bit nonces and 128-bit tags, with the
//! names of the `aes-gcm` and `aead` crates.

use crate::aes::Aes256;
use crate::ghash::{Ghash, HashKey};
use crate::kernels::Keys;
use crate::subtle::equal;

use aead::{Aead, Error, InvalidLength, KeyInit, Nonce, Payload};

const TAG_LEN: usize = 16;

/// The longest text and associated data, as in the `aes-gcm` crate.
const MOST_BYTES: u64 = 1 << 36;

pub mod aead {
    //! The traits and types that `aes_gcm::aead` has.

    use std::fmt;
    use std::marker::PhantomData;

    use crate::rand::fill;

    /// Encryption or decryption failed. It never says why.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Error;

    impl fmt::Display for Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("aead::Error")
        }
    }

    impl std::error::Error for Error {}

    /// A key or a nonce of the wrong length.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InvalidLength;

    impl fmt::Display for InvalidLength {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Invalid Length")
        }
    }

    impl std::error::Error for InvalidLength {}

    /// A 96-bit nonce for the cipher `C`.
    pub struct Nonce<C> {
        bytes: [u8; 12],
        cipher: PhantomData<C>,
    }

    impl<C> Nonce<C> {
        pub fn as_slice(&self) -> &[u8] {
            &self.bytes
        }

        pub fn to_vec(&self) -> Vec<u8> {
            self.bytes.to_vec()
        }

        pub(super) fn bytes(&self) -> &[u8; 12] {
            &self.bytes
        }
    }

    impl<C> Clone for Nonce<C> {
        fn clone(&self) -> Nonce<C> {
            Nonce::from(self.bytes)
        }
    }

    impl<C> fmt::Debug for Nonce<C> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Debug::fmt(&self.bytes, f)
        }
    }

    impl<C> From<[u8; 12]> for Nonce<C> {
        fn from(bytes: [u8; 12]) -> Nonce<C> {
            Nonce {
                bytes,
                cipher: PhantomData,
            }
        }
    }

    impl<'a, C> TryFrom<&'a [u8]> for Nonce<C> {
        type Error = InvalidLength;

        fn try_from(slice: &'a [u8]) -> Result<Nonce<C>, InvalidLength> {
            if slice.len() != 12 {
                return Err(InvalidLength);
            }
            let mut bytes = [0u8; 12];
            bytes.copy_from_slice(slice);
            Ok(Nonce::from(bytes))
        }
    }

    /// Fresh values from the system's random source. It panics if that fails.
    pub trait Generate: Sized {
        fn generate() -> Self;
    }

    impl<C> Generate for Nonce<C> {
        fn generate() -> Nonce<C> {
            let mut bytes = [0u8; 12];
            fill(&mut bytes);
            Nonce::from(bytes)
        }
    }

    pub trait KeyInit: Sized {
        fn new(key: &[u8; 32]) -> Self;
        fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength>;
    }

    /// A text and the data that is authenticated with it, but not encrypted.
    #[derive(Debug, Clone, Copy)]
    pub struct Payload<'msg, 'aad> {
        pub msg: &'msg [u8],
        pub aad: &'aad [u8],
    }

    impl<'msg> From<&'msg [u8]> for Payload<'msg, 'static> {
        fn from(msg: &'msg [u8]) -> Payload<'msg, 'static> {
            Payload { msg, aad: &[] }
        }
    }

    pub trait Aead: Sized {
        /// The ciphertext, and then its tag.
        fn encrypt<'msg, 'aad>(
            &self,
            nonce: &Nonce<Self>,
            plaintext: impl Into<Payload<'msg, 'aad>>,
        ) -> Result<Vec<u8>, Error>;

        /// Takes what `encrypt` gives, and checks the tag before it decrypts.
        fn decrypt<'msg, 'aad>(
            &self,
            nonce: &Nonce<Self>,
            ciphertext: impl Into<Payload<'msg, 'aad>>,
        ) -> Result<Vec<u8>, Error>;
    }
}

/// An expanded key.
#[derive(Clone)]
pub struct Aes256Gcm {
    cipher: Cipher,
}

/// Both do the same, on the processors that they are for.
#[derive(Clone)]
enum Cipher {
    Instructions(Keys),
    Portable(Portable),
}

/// The cipher in Rust, for any processor.
#[derive(Clone)]
struct Portable {
    aes: Aes256,
    hash_key: HashKey,
}

impl KeyInit for Aes256Gcm {
    fn new(key: &[u8; 32]) -> Aes256Gcm {
        match Keys::new(key) {
            Some(keys) => Aes256Gcm {
                cipher: Cipher::Instructions(keys),
            },
            None => Aes256Gcm::portable(key),
        }
    }

    fn new_from_slice(key: &[u8]) -> Result<Aes256Gcm, InvalidLength> {
        if key.len() != 32 {
            return Err(InvalidLength);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(key);
        Ok(Aes256Gcm::new(&bytes))
    }
}

impl Aead for Aes256Gcm {
    fn encrypt<'msg, 'aad>(
        &self,
        nonce: &Nonce<Aes256Gcm>,
        plaintext: impl Into<Payload<'msg, 'aad>>,
    ) -> Result<Vec<u8>, Error> {
        let payload: Payload<'msg, 'aad> = plaintext.into();
        let mut out = Vec::with_capacity(payload.msg.len() + TAG_LEN);
        out.extend_from_slice(payload.msg);
        let tag = self.encrypt_in_place_detached(nonce, payload.aad, out.as_mut_slice())?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt<'msg, 'aad>(
        &self,
        nonce: &Nonce<Aes256Gcm>,
        ciphertext: impl Into<Payload<'msg, 'aad>>,
    ) -> Result<Vec<u8>, Error> {
        let payload: Payload<'msg, 'aad> = ciphertext.into();
        if payload.msg.len() < TAG_LEN {
            return Err(Error);
        }
        let (text, tag) = payload.msg.split_at(payload.msg.len() - TAG_LEN);
        let mut out = text.to_vec();
        self.decrypt_in_place_detached(nonce, payload.aad, out.as_mut_slice(), tag)?;
        Ok(out)
    }
}

impl Aes256Gcm {
    /// What `new` makes on a processor without instructions for AES, so that tests
    /// can check it on any.
    #[doc(hidden)]
    pub fn portable(key: &[u8; 32]) -> Aes256Gcm {
        Aes256Gcm {
            cipher: Cipher::Portable(Portable::new(key)),
        }
    }

    /// Encrypts `text` where it is and gives its tag.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &Nonce<Aes256Gcm>,
        aad: &[u8],
        text: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        check_lengths(aad, text)?;
        match &self.cipher {
            Cipher::Instructions(keys) => Ok(keys.seal(nonce.bytes(), aad, text)),
            Cipher::Portable(portable) => {
                let first = portable.keystream(nonce.bytes(), 1);
                portable.apply_keystream(nonce.bytes(), &first, text);
                Ok(portable.tag(aad, text, &first))
            }
        }
    }

    /// Decrypts `text` where it is if `tag` is its tag. If not, `text` stays.
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &Nonce<Aes256Gcm>,
        aad: &[u8],
        text: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        check_lengths(aad, text)?;
        match &self.cipher {
            Cipher::Instructions(keys) => {
                let want = keys.tag(nonce.bytes(), aad, text);
                if !bool::from(equal(&want, tag)) {
                    return Err(Error);
                }
                keys.crypt(nonce.bytes(), text);
            }
            Cipher::Portable(portable) => {
                let first = portable.keystream(nonce.bytes(), 1);
                let want = portable.tag(aad, text, &first);
                if !bool::from(equal(&want, tag)) {
                    return Err(Error);
                }
                portable.apply_keystream(nonce.bytes(), &first, text);
            }
        }
        Ok(())
    }
}

impl Portable {
    fn new(key: &[u8; 32]) -> Portable {
        let aes = Aes256::new(key);
        let mut zeros = [0u32; 16];
        aes.encrypt4(&mut zeros);
        let hash_key = HashKey::new(
            pair(zeros[0], zeros[1]).swap_bytes(),
            pair(zeros[2], zeros[3]).swap_bytes(),
        );
        Portable { aes, hash_key }
    }

    /// The encryption of four counter blocks from `counter` on, as eight
    /// little-endian words.
    fn keystream(&self, n: &[u8; 12], counter: u32) -> [u64; 8] {
        let n0 = u32::from_le_bytes([n[0], n[1], n[2], n[3]]);
        let n1 = u32::from_le_bytes([n[4], n[5], n[6], n[7]]);
        let n2 = u32::from_le_bytes([n[8], n[9], n[10], n[11]]);
        let count = |i: u32| -> u32 { counter.wrapping_add(i).swap_bytes() };
        let mut b = [
            n0,
            n1,
            n2,
            count(0),
            n0,
            n1,
            n2,
            count(1),
            n0,
            n1,
            n2,
            count(2),
            n0,
            n1,
            n2,
            count(3),
        ];
        self.aes.encrypt4(&mut b);
        [
            pair(b[0], b[1]),
            pair(b[2], b[3]),
            pair(b[4], b[5]),
            pair(b[6], b[7]),
            pair(b[8], b[9]),
            pair(b[10], b[11]),
            pair(b[12], b[13]),
            pair(b[14], b[15]),
        ]
    }

    /// `first` is the keystream from counter 1, whose first block is the
    /// tag's mask. The text starts at counter 2.
    fn apply_keystream(&self, nonce: &[u8; 12], first: &[u64; 8], text: &mut [u8]) {
        let head = text.len().min(48);
        let (start, rest) = text.split_at_mut(head);
        xor(start, &first[2..]);
        let mut counter: u32 = 5;
        for chunk in rest.chunks_mut(64) {
            xor(chunk, &self.keystream(nonce, counter));
            counter = counter.wrapping_add(4);
        }
    }

    fn tag(&self, aad: &[u8], text: &[u8], first: &[u64; 8]) -> [u8; 16] {
        let mut hash = Ghash::new(&self.hash_key);
        hash.update_padded(aad);
        hash.update_padded(text);
        let (high, low) = hash.finish(aad.len(), text.len());
        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&(high.swap_bytes() ^ first[0]).to_le_bytes());
        tag[8..].copy_from_slice(&(low.swap_bytes() ^ first[1]).to_le_bytes());
        tag
    }
}

fn check_lengths(aad: &[u8], text: &[u8]) -> Result<(), Error> {
    if text.len() as u64 > MOST_BYTES || aad.len() as u64 > MOST_BYTES {
        return Err(Error);
    }
    Ok(())
}

#[inline(always)]
fn pair(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

/// Mixes a keystream of little-endian words into at most as many bytes.
fn xor(text: &mut [u8], words: &[u64]) {
    for (bytes, word) in text.chunks_mut(8).zip(words.iter()) {
        if bytes.len() == 8 {
            let old = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            bytes.copy_from_slice(&(old ^ *word).to_le_bytes());
        } else {
            let mask = word.to_le_bytes();
            for (b, m) in bytes.iter_mut().zip(mask.iter()) {
                *b ^= *m;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::aead::Generate;
    use super::*;
    use crate::hex::{decode, encode};

    fn cipher(key: &str) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(decode(key).as_slice()).unwrap()
    }

    fn nonce(hex: &str) -> Nonce<Aes256Gcm> {
        Nonce::<Aes256Gcm>::try_from(decode(hex).as_slice()).unwrap()
    }

    /// The GCM specification's AES-256 test cases 13 to 16.
    #[test]
    fn nist_gcm_cases() {
        let zeros = "00".repeat(32);
        // The published key is one 128-bit half, twice.
        let doubled = "feffe9928665731c6d6a8f9467308308".repeat(2);
        let text = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
        let short = &text[..120];
        let aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
        let sealed = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad";
        let cases: Vec<(&str, &str, String, &str, String, &str)> = vec![
            (
                zeros.as_str(),
                "000000000000000000000000",
                String::new(),
                "",
                String::new(),
                "530f8afbc74536b9a963b4f1c4cb738b",
            ),
            (
                zeros.as_str(),
                "000000000000000000000000",
                "00".repeat(16),
                "",
                "cea7403d4d606b6e074ec5d3baf39d18".to_string(),
                "d0d1c8a799996bf0265b98b5d48ab919",
            ),
            (
                doubled.as_str(),
                "cafebabefacedbaddecaf888",
                text.to_string(),
                "",
                sealed.to_string(),
                "b094dac5d93471bdec1a502270e3cc6c",
            ),
            (
                doubled.as_str(),
                "cafebabefacedbaddecaf888",
                short.to_string(),
                aad,
                sealed[..120].to_string(),
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        let bytes = |key: &str| -> [u8; 32] { decode(key).as_slice().try_into().unwrap() };
        // Each with the processor's instructions, if it has them, and in Rust.
        for i in 0..2 * cases.len() {
            let (key, iv, plain, aad, sealed, tag) = &cases[i / 2];
            let nonce = nonce(iv);
            let cipher = if i % 2 == 0 {
                cipher(key)
            } else {
                Aes256Gcm::portable(&bytes(key))
            };
            let (plain, aad) = (decode(plain.as_str()), decode(aad));
            let got = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: plain.as_slice(),
                        aad: aad.as_slice(),
                    },
                )
                .unwrap();
            assert_eq!(encode(got.as_slice()), format!("{sealed}{tag}"));
            let back = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: got.as_slice(),
                        aad: aad.as_slice(),
                    },
                )
                .unwrap();
            assert_eq!(back, plain);
        }
    }

    #[test]
    fn any_changed_bit_is_refused() {
        let cipher = cipher("07".repeat(32).as_str());
        let nonce = nonce("000102030405060708090a0b");
        let aad: &[u8] = b"header";
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: b"a short text",
                    aad,
                },
            )
            .unwrap();
        for at in 0..sealed.len() {
            for bit in 0..8u32 {
                let mut bad = sealed.clone();
                bad[at] ^= 1u8 << bit;
                assert_eq!(
                    cipher.decrypt(
                        &nonce,
                        Payload {
                            msg: bad.as_slice(),
                            aad
                        }
                    ),
                    Err(Error)
                );
            }
        }
        for len in 0..sealed.len() {
            assert_eq!(
                cipher.decrypt(
                    &nonce,
                    Payload {
                        msg: &sealed[..len],
                        aad
                    }
                ),
                Err(Error)
            );
        }
        assert_eq!(cipher.decrypt(&nonce, sealed.as_slice()), Err(Error));
    }

    #[test]
    fn lengths_and_random_nonces() {
        assert!(Nonce::<Aes256Gcm>::try_from([0u8; 11].as_slice()).is_err());
        assert!(Nonce::<Aes256Gcm>::try_from([0u8; 13].as_slice()).is_err());
        assert!(Aes256Gcm::new_from_slice(&[0u8; 16]).is_err());
        let a = Nonce::<Aes256Gcm>::generate();
        let b = Nonce::<Aes256Gcm>::generate();
        assert_ne!(a.to_vec(), b.to_vec());
        assert_eq!(a.as_slice(), a.clone().as_slice());
    }

    /// RFC 7516, appendix A.1: the JWE example that A256GCM encrypts.
    #[test]
    fn rfc_7516_example() {
        use crate::base64::Engine;
        use crate::base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key: [u8; 32] = [
            177, 161, 244, 128, 84, 143, 225, 115, 63, 180, 3, 255, 107, 154, 212, 246, 138, 7, 110,
            91, 112, 46, 34, 105, 47, 130, 203, 46, 122, 234, 64, 252,
        ];
        let header = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ";
        let iv = URL_SAFE_NO_PAD.decode("48V1_ALb6US04U3b").unwrap();
        let mut sealed = URL_SAFE_NO_PAD
            .decode("5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A")
            .unwrap();
        sealed.extend_from_slice(
            URL_SAFE_NO_PAD
                .decode("XFBoMYUZodetZdvTiFvSkQ")
                .unwrap()
                .as_slice(),
        );
        let cipher = Aes256Gcm::new((&key).into());
        let nonce = Nonce::<Aes256Gcm>::try_from(&iv[..]).unwrap();
        let got = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &sealed,
                    aad: header.as_bytes(),
                },
            )
            .unwrap();
        let text: &[u8] = b"The true sign of intelligence is not knowledge but imagination.";
        assert_eq!(got.as_slice(), text);
    }
}
