//! Verifying RS256 signatures (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017), with
//! the names of `ring::signature` and its decision on every input.
//!
//! All of it is public: keys, messages and signatures. So nothing here takes
//! care to run in constant time.

use std::fmt;

use crate::bignum::{Modulus, from_bytes, is_less, to_bytes};
use crate::sha2::{Digest, Sha256};

/// The signature or the key isn't valid. It never says why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unspecified;

impl fmt::Display for Unspecified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ring::error::Unspecified")
    }
}

impl std::error::Error for Unspecified {}

/// Which keys a verification accepts, by the length of the modulus in bytes.
#[derive(Debug, Clone, Copy)]
pub struct RsaParameters {
    shortest: usize,
    longest: usize,
}

/// PKCS #1 v1.5 padding and SHA-256, for keys of 2048 to 8192 bits. As in ring,
/// a modulus of 2041 bits is enough, since its length is counted in bytes.
pub static RSA_PKCS1_2048_8192_SHA256: RsaParameters = RsaParameters {
    shortest: 256,
    longest: 1024,
};

/// A public key as big-endian numbers without leading zeros.
#[derive(Debug, Clone, Copy)]
pub struct RsaPublicKeyComponents<B> {
    pub n: B,
    pub e: B,
}

impl<B: AsRef<[u8]>> RsaPublicKeyComponents<B> {
    /// Whether `signature` is the key's signature of `message`.
    pub fn verify(
        &self,
        parameters: &RsaParameters,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        let (n, e): (&[u8], &[u8]) = (self.n.as_ref(), self.e.as_ref());
        if n.len() < parameters.shortest
            || n.len() > parameters.longest
            || !is_modulus(n)
            || !is_exponent(e, 3)
            || signature.len() != n.len()
        {
            return Err(Unspecified);
        }
        let modulus = Modulus::new(from_bytes(n));
        let number = from_bytes(signature);
        if !is_less(number.as_slice(), modulus.limbs()) || number.iter().all(|&limb| limb == 0) {
            return Err(Unspecified);
        }
        // The whole encoding is built and compared. Parsing what the signature
        // holds instead is how forgeries with odd padding get through.
        let opened = to_bytes(modulus.power(number.as_slice(), e).as_slice(), n.len());
        if opened == encode(message, n.len()) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }
}

/// Odd, with no leading zero.
pub(crate) fn is_modulus(n: &[u8]) -> bool {
    !n.is_empty() && n[0] != 0 && n[n.len() - 1] & 1 == 1
}

/// Odd, from `least` to 2^33 - 1, with no leading zero.
pub(crate) fn is_exponent(e: &[u8], least: u64) -> bool {
    if e.is_empty() || e.len() > 5 || e[0] == 0 {
        return false;
    }
    let value = e.iter().fold(0u64, |value, b| (value << 8) | u64::from(*b));
    value & 1 == 1 && value >= least && value < 1 << 33
}

/// EMSA-PKCS1-v1_5: 0, 1, at least eight times 255, 0, and a DigestInfo that
/// names SHA-256 with NULL parameters. `len` is at least 62.
pub(crate) fn encode(message: &[u8], len: usize) -> Vec<u8> {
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
}
