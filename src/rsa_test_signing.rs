//! Making RS256 signatures, for tests only.
//!
//! **Never give this a real key.** It takes a time that depends on the private
//! key's bits, and leaves them in memory. It is here so that tests can sign the
//! tokens which `signature` then verifies.

use std::fmt;

use crate::bignum::{Modulus, from_bytes, is_less, to_bytes};
use crate::sha2::{Digest, Sha256};
use crate::signature::{RsaPublicKeyComponents, Unspecified};

/// A private key that can't be used, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRejected(&'static str);

impl fmt::Display for KeyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for KeyRejected {}

/// A test key of 2048 to 4096 bits.
pub struct RsaKeyPair {
    public: RsaPublicKeyComponents<Vec<u8>>,
    /// The private exponent.
    d: Vec<u8>,
}

/// rsaEncryption with NULL parameters, inside its SEQUENCE.
static RSA_ENCRYPTION: [u8; 13] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const SEQUENCE: u8 = 0x30;
const ATTRIBUTES: u8 = 0xa0;

impl RsaKeyPair {
    /// Reads a PKCS #8 (RFC 5208) document in DER. The primes and what derives
    /// from them have to be there, but aren't checked or used.
    pub fn from_pkcs8(document: &[u8]) -> Result<RsaKeyPair, KeyRejected> {
        let mut outer = Reader { rest: document };
        let mut info = outer.nested(SEQUENCE)?;
        outer.end()?;
        if info.value(INTEGER)? != [0] {
            return Err(KeyRejected("version not supported"));
        }
        if info.value(SEQUENCE)? != RSA_ENCRYPTION {
            return Err(KeyRejected("not an RSA key"));
        }
        let mut wrapped = info.nested(OCTET_STRING)?;
        if info.rest.first() == Some(&ATTRIBUTES) {
            info.value(ATTRIBUTES)?;
        }
        info.end()?;

        let mut key = wrapped.nested(SEQUENCE)?;
        wrapped.end()?;
        if key.value(INTEGER)? != [0] {
            return Err(KeyRejected("version not supported"));
        }
        let n = key.unsigned()?;
        let e = key.unsigned()?;
        let d = key.unsigned()?;
        for _ in 0..5 {
            // p, q, d mod p - 1, d mod q - 1 and 1 / q mod p.
            key.unsigned()?;
        }
        key.end()?;

        if n.len() < 256 || n.len() > 512 || !is_modulus(n) || !is_exponent(e, 65_537) {
            return Err(KeyRejected("public key out of range"));
        }
        let modulus = from_bytes(n);
        let mut exponent = from_bytes(d);
        exponent.resize(modulus.len().max(exponent.len()), 0);
        if exponent.len() > modulus.len()
            || !is_less(exponent.as_slice(), modulus.as_slice())
            || exponent[0] & 1 == 0
            || d == [1]
        {
            return Err(KeyRejected("private exponent out of range"));
        }
        Ok(RsaKeyPair {
            public: RsaPublicKeyComponents {
                n: n.to_vec(),
                e: e.to_vec(),
            },
            d: d.to_vec(),
        })
    }

    pub fn public(&self) -> &RsaPublicKeyComponents<Vec<u8>> {
        &self.public
    }

    /// The signature of `message`, as long as the modulus. It fails if the
    /// private exponent isn't the public key's.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Unspecified> {
        let len = self.public.n.len();
        let modulus = Modulus::new(from_bytes(self.public.n.as_slice()));
        let encoded = from_bytes(encode(message, len).as_slice());
        let signature = modulus.power(encoded.as_slice(), self.d.as_slice());
        if modulus.power(signature.as_slice(), self.public.e.as_slice()) != encoded {
            return Err(Unspecified);
        }
        Ok(to_bytes(signature.as_slice(), len))
    }
}

/// What is left of some DER.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], KeyRejected> {
        if count > self.rest.len() {
            return Err(KeyRejected("DER ends early"));
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    /// The content of the next element, which has to have `tag` and the
    /// shortest form of its length.
    fn value(&mut self, tag: u8) -> Result<&'a [u8], KeyRejected> {
        let head = self.take(2)?;
        if head[0] != tag {
            return Err(KeyRejected("another DER tag"));
        }
        let (len, least): (usize, usize) = match head[1] {
            0x81 => (usize::from(self.take(1)?[0]), 0x80),
            0x82 => {
                let bytes = self.take(2)?;
                (usize::from(bytes[0]) << 8 | usize::from(bytes[1]), 0x100)
            }
            short => (usize::from(short), 0),
        };
        if len < least || head[1] == 0x80 || head[1] > 0x82 {
            return Err(KeyRejected("DER length not supported"));
        }
        self.take(len)
    }

    fn nested(&mut self, tag: u8) -> Result<Reader<'a>, KeyRejected> {
        Ok(Reader {
            rest: self.value(tag)?,
        })
    }

    /// An INTEGER that isn't negative, without the zero that shows so.
    fn unsigned(&mut self) -> Result<&'a [u8], KeyRejected> {
        let value = self.value(INTEGER)?;
        match value.first() {
            Some(0) if value.len() == 1 => Ok(value),
            Some(0) if value[1] >= 0x80 => Ok(&value[1..]),
            Some(1..=0x7f) => Ok(value),
            _ => Err(KeyRejected("not an unsigned DER integer")),
        }
    }

    fn end(&self) -> Result<(), KeyRejected> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(KeyRejected("DER has more after its end"))
        }
    }
}

/// Odd, with no leading zero.
fn is_modulus(n: &[u8]) -> bool {
    !n.is_empty() && n[0] != 0 && n[n.len() - 1] & 1 == 1
}

/// Odd, from `least` to 2^33 - 1, with no leading zero.
fn is_exponent(e: &[u8], least: u64) -> bool {
    if e.is_empty() || e.len() > 5 || e[0] == 0 {
        return false;
    }
    let value = e.iter().fold(0u64, |value, b| (value << 8) | u64::from(*b));
    value & 1 == 1 && value >= least && value < 1 << 33
}

/// EMSA-PKCS1-v1_5: 0, 1, at least eight times 255, 0, and a DigestInfo that
/// names SHA-256 with NULL parameters. `len` is at least 62.
fn encode(message: &[u8], len: usize) -> Vec<u8> {
    let prefix: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut out = vec![0xffu8; len];
    let info = len - prefix.len() - 32;
    out[0] = 0;
    out[1] = 1;
    out[info - 1] = 0;
    out[info..len - 32].copy_from_slice(&prefix);
    out[len - 32..].copy_from_slice(Sha256::digest(message).as_slice());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::{Digest, Sha256};
    use crate::signature::RSA_PKCS1_2048_8192_SHA256;
    use crate::test_keys::{TEST_KEY_A, TEST_KEY_B};

    #[test]
    fn exponents() {
        let max: &[u8] = &[1, 0xff, 0xff, 0xff, 0xff];
        for good in [&[3u8][..], &[1, 0, 1], max] {
            assert!(is_exponent(good, 3));
        }
        let bad: [&[u8]; 8] = [
            &[],
            &[0],
            &[1],
            &[2],
            &[4],
            &[0, 3],
            &[2, 0, 0, 0, 1],
            &[1, 0, 0, 0, 0, 1],
        ];
        for bad in bad {
            assert!(!is_exponent(bad, 3), "{bad:?}");
        }
        assert!(!is_exponent(&[3], 65_537));
    }

    #[test]
    fn encoding() {
        let em = encode(b"abc", 256);
        assert_eq!(em[..2], [0, 1]);
        assert!(em[2..204].iter().all(|&b| b == 0xff));
        assert_eq!(em[204..208], [0, 0x30, 0x31, 0x30]);
        assert_eq!(em[224..], *Sha256::digest(b"abc"));
    }

    /// The hashes of what OpenSSL signs with the same keys.
    #[test]
    fn signatures_are_openssl_s() {
        for (key, hash) in [
            (
                TEST_KEY_A.as_slice(),
                "79ea2714174ce6f1eb95f74ec8f29da83f0b0cc9d38ffd922455d3b44de024fc",
            ),
            (
                TEST_KEY_B.as_slice(),
                "1acde886d392fd17bc09092003f47858d1d00b56f6f24fdfec5b1f654064f4d8",
            ),
        ] {
            let key = RsaKeyPair::from_pkcs8(key).unwrap();
            let signature = key.sign(b"header.claims").unwrap();
            assert_eq!(format!("{:x}", Sha256::digest(&signature)), hash);
        }
    }

    #[test]
    fn verifying_what_was_signed() {
        let key = RsaKeyPair::from_pkcs8(&TEST_KEY_A).unwrap();
        let other = RsaKeyPair::from_pkcs8(&TEST_KEY_B).unwrap();
        let public = key.public();
        let check = |message: &[u8], signature: &[u8]| -> bool {
            public
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok()
        };
        let signature = key.sign(b"message").unwrap();
        assert!(check(b"message", signature.as_slice()));
        assert!(!check(b"messagf", signature.as_slice()));
        assert!(!check(
            b"message",
            other.sign(b"message").unwrap().as_slice()
        ));
        assert!(!check(b"message", &signature[1..]));
        assert!(!check(b"message", &[&signature[..], &[0]].concat()));
        assert!(!check(b"message", &[&[0], &signature[..]].concat()));
        assert!(!check(b"message", &[0u8; 256]));
        assert!(!check(b"message", public.n.as_slice()));
        assert!(!check(b"message", &[]));
        for at in (0..256usize).step_by(17) {
            let mut bad = signature.clone();
            bad[at] ^= 1;
            assert!(!check(b"message", bad.as_slice()));
        }
    }

    /// A signature whose padding is right but for one thing is refused, even
    /// though it opens to the right hash.
    #[test]
    fn padding_is_compared_whole() {
        let key = RsaKeyPair::from_pkcs8(&TEST_KEY_A).unwrap();
        let modulus = Modulus::new(from_bytes(key.public().n.as_slice()));
        let right = encode(b"message", 256);
        // Each field's ends: padding, separator, DigestInfo and hash.
        for at in [
            0usize, 1, 2, 100, 203, 204, 205, 220, 221, 223, 224, 255, 256,
        ] {
            let mut em = right.clone();
            if at < 256 {
                em[at] ^= 1;
            }
            let signature = modulus.power(from_bytes(em.as_slice()).as_slice(), key.d.as_slice());
            let signature = to_bytes(signature.as_slice(), 256);
            // The first byte turns the number into one above the modulus.
            let result = key.public().verify(
                &RSA_PKCS1_2048_8192_SHA256,
                b"message",
                signature.as_slice(),
            );
            assert_eq!(result.is_ok(), at == 256, "{at}");
        }
    }

    #[test]
    fn damaged_documents() {
        let whole = TEST_KEY_A.to_vec();
        for len in 0..whole.len() {
            assert!(RsaKeyPair::from_pkcs8(&whole[..len]).is_err());
        }
        let mut longer = whole.clone();
        longer.push(0);
        assert!(RsaKeyPair::from_pkcs8(longer.as_slice()).is_err());
        // The version, the algorithm, and the inner version.
        for at in [6usize, 12, 32] {
            let mut bad = whole.clone();
            bad[at] ^= 1;
            assert!(RsaKeyPair::from_pkcs8(bad.as_slice()).is_err(), "{at}");
        }
    }
}
