//! HMAC (RFC 2104) over a 64-byte-block hash, with the names of the `hmac` crate.

use std::fmt;

use rattle_crypto_core::mac;

use crate::sha2::{Digest, Output};
use crate::subtle::equal;

/// Never returned: HMAC takes a key of any length. It is here for the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

impl fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid Length")
    }
}

impl std::error::Error for InvalidLength {}

/// The tag did not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacError;

impl fmt::Display for MacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MAC tag mismatch")
    }
}

impl std::error::Error for MacError {}

/// A finished tag. It has no `==`: compare with `Mac::verify_slice` or `ct_eq`.
#[derive(Clone)]
pub struct CtOutput(Output);

impl CtOutput {
    pub fn into_bytes(self) -> Output {
        self.0
    }
}

pub trait Mac: Sized {
    fn new_from_slice(key: &[u8]) -> Result<Self, InvalidLength>;
    fn update(&mut self, data: &[u8]);
    fn chain_update(self, data: &[u8]) -> Self;
    fn finalize(self) -> CtOutput;
    /// Compares in constant time. A tag of another length is an error.
    fn verify_slice(self, tag: &[u8]) -> Result<(), MacError>;
}

/// A keyed state: what HMAC and HKDF need of a hash.
#[doc(hidden)]
pub trait Keyed: Clone {
    fn with_key(key: &[u8]) -> Self;
    fn absorb(&mut self, data: &[u8]);
    fn tag(self) -> Output;
    /// HKDF's expansion under this key. False if that is too long.
    fn expand(&self, info: &[u8], okm: &mut [u8]) -> bool;
}

/// HMAC-SHA-256, which `proved/mac` computes.
#[doc(hidden)]
#[derive(Clone)]
pub struct HmacSha256(mac::HmacSha256);

impl Keyed for HmacSha256 {
    fn with_key(key: &[u8]) -> HmacSha256 {
        HmacSha256(mac::HmacSha256::new(key))
    }

    fn absorb(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn tag(self) -> Output {
        Output::from(self.0.finalize())
    }

    fn expand(&self, info: &[u8], okm: &mut [u8]) -> bool {
        mac::hkdf_expand_from(&self.0, info, okm)
    }
}

/// A MAC of the hash `D`, with its key already in.
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    keyed: D::Keyed,
}

impl<D: Digest> Hmac<D> {
    pub(crate) fn with_key(key: &[u8]) -> Hmac<D> {
        Hmac {
            keyed: <D::Keyed as Keyed>::with_key(key),
        }
    }

    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.keyed.absorb(data);
    }

    pub(crate) fn tag(self) -> Output {
        self.keyed.tag()
    }

    pub(crate) fn expand(&self, info: &[u8], okm: &mut [u8]) -> bool {
        self.keyed.expand(info, okm)
    }
}

impl<D: Digest> Mac for Hmac<D> {
    fn new_from_slice(key: &[u8]) -> Result<Hmac<D>, InvalidLength> {
        Ok(Hmac::with_key(key))
    }

    fn update(&mut self, data: &[u8]) {
        self.absorb(data);
    }

    fn chain_update(self, data: &[u8]) -> Hmac<D> {
        let mut mac = self;
        mac.absorb(data);
        mac
    }

    fn finalize(self) -> CtOutput {
        CtOutput(self.tag())
    }

    fn verify_slice(self, tag: &[u8]) -> Result<(), MacError> {
        let computed = self.tag();
        if bool::from(equal(computed.as_slice(), tag)) {
            Ok(())
        } else {
            Err(MacError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode;
    use crate::sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    fn mac(key: &[u8], data: &[u8]) -> HmacSha256 {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
        mac.update(data);
        mac
    }

    /// RFC 4231: (key, data, tag), with case 5's tag cut to 128 bits.
    #[test]
    fn rfc_4231() {
        let long_key = [0xaau8; 131];
        let counting: Vec<u8> = (1..=25u8).collect();
        let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
            (vec![0x0b; 20], b"Hi There".to_vec(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (vec![0xaa; 20], vec![0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (counting, vec![0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (vec![0x0c; 20], b"Test With Truncation".to_vec(), "a3b6167473100ee06e0c796c2955552b"),
            (long_key.to_vec(), b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (long_key.to_vec(), b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(), "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ];
        for (i, (key, data, tag)) in cases.iter().enumerate() {
            let got = mac(key.as_slice(), data.as_slice()).finalize().into_bytes();
            assert_eq!(&encode(got.as_slice())[..tag.len()], *tag, "case {}", i + 1);
        }
    }

    #[test]
    fn verify_accepts_only_the_whole_tag() {
        let tag = mac(b"key", b"data").finalize().into_bytes();
        assert_eq!(mac(b"key", b"data").verify_slice(tag.as_slice()), Ok(()));
        assert_eq!(mac(b"key", b"data").verify_slice(&tag[..31]), Err(MacError));
        assert_eq!(
            mac(b"key", b"datb").verify_slice(tag.as_slice()),
            Err(MacError)
        );
        assert_eq!(mac(b"key", b"data").verify_slice(&[]), Err(MacError));
    }

    /// RFC 7515, appendix A.1: a token signed with HS256.
    #[test]
    fn rfc_7515_example() {
        use crate::base64::Engine;
        use crate::base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = URL_SAFE_NO_PAD
            .decode("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
            .unwrap();
        let input = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let got = mac(key.as_slice(), input.as_bytes()).finalize().into_bytes();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(got.as_slice()),
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
    }
}
