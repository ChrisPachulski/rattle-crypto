//! HKDF (RFC 5869), with the names of the `hkdf` crate.

use std::fmt;

use crate::hmac::Hmac;
use crate::sha2::{Digest, Output};

/// More than 255 blocks of output were asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

impl fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid number of blocks, too large output")
    }
}

impl std::error::Error for InvalidLength {}

/// A pseudorandom key shorter than the hash's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPrkLength;

impl fmt::Display for InvalidPrkLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid pseudorandom key length, too short")
    }
}

impl std::error::Error for InvalidPrkLength {}

/// An extracted key, ready to expand any number of times.
#[derive(Clone)]
pub struct Hkdf<D: Digest> {
    hmac: Hmac<D>,
}

impl<D: Digest> Hkdf<D> {
    /// Extracts. No salt is the same as 32 zero bytes.
    pub fn new(salt: Option<&[u8]>, ikm: &[u8]) -> Hkdf<D> {
        let (_, hkdf) = Hkdf::extract(salt, ikm);
        hkdf
    }

    pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> (Output, Hkdf<D>) {
        let empty: &[u8] = &[];
        let mut extractor = Hmac::<D>::with_key(salt.unwrap_or(empty));
        extractor.absorb(ikm);
        let prk = extractor.tag();
        let hmac = Hmac::with_key(prk.as_slice());
        (prk, Hkdf { hmac })
    }

    pub fn from_prk(prk: &[u8]) -> Result<Hkdf<D>, InvalidPrkLength> {
        if prk.len() < 32 {
            return Err(InvalidPrkLength);
        }
        Ok(Hkdf {
            hmac: Hmac::with_key(prk),
        })
    }

    pub fn expand(&self, info: &[u8], okm: &mut [u8]) -> Result<(), InvalidLength> {
        if okm.len() > 255 * 32 {
            return Err(InvalidLength);
        }
        let mut previous: Option<Output> = None;
        let mut counter: u8 = 0;
        for block in okm.chunks_mut(32) {
            counter += 1;
            let mut mac = self.hmac.clone();
            if let Some(output) = previous {
                mac.absorb(output.as_slice());
            }
            mac.absorb(info);
            mac.absorb(&[counter]);
            let output = mac.tag();
            block.copy_from_slice(&output.as_slice()[..block.len()]);
            previous = Some(output);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{decode, encode};
    use crate::sha2::Sha256;

    /// RFC 5869, appendices A.1 to A.3: (ikm, salt, info, prk, okm).
    #[test]
    fn rfc_5869() {
        let run = |from: u8, len: u8| -> Vec<u8> { (0..len).map(|i| from + i).collect() };
        let cases: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, &str, &str)> = vec![
            (
                vec![0x0b; 22],
                run(0, 13),
                run(0xf0, 10),
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            ),
            (
                run(0, 80),
                run(0x60, 80),
                run(0xb0, 80),
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            ),
            (
                vec![0x0b; 22],
                Vec::new(),
                Vec::new(),
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            ),
        ];
        for (ikm, salt, info, prk, okm) in cases.iter() {
            let (got_prk, hkdf) = Hkdf::<Sha256>::extract(Some(salt.as_slice()), ikm.as_slice());
            assert_eq!(encode(got_prk.as_slice()), *prk);
            let mut out = vec![0u8; okm.len() / 2];
            hkdf.expand(info.as_slice(), out.as_mut_slice()).unwrap();
            assert_eq!(encode(out.as_slice()), *okm);
            let again = Hkdf::<Sha256>::from_prk(decode(prk).as_slice()).unwrap();
            again.expand(info.as_slice(), out.as_mut_slice()).unwrap();
            assert_eq!(encode(out.as_slice()), *okm);
        }
    }

    #[test]
    fn limits() {
        let hkdf = Hkdf::<Sha256>::new(None, b"secret");
        let mut most = vec![0u8; 255 * 32];
        assert_eq!(hkdf.expand(b"", most.as_mut_slice()), Ok(()));
        let mut over = vec![0u8; 255 * 32 + 1];
        assert_eq!(hkdf.expand(b"", over.as_mut_slice()), Err(InvalidLength));
        assert_eq!(hkdf.expand(b"", &mut []), Ok(()));
        assert!(Hkdf::<Sha256>::from_prk(&[0u8; 31]).is_err());
    }
}
