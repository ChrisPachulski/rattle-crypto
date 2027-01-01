//! Verifying RS256 signatures (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017), with
//! the names of `ring::signature` and its decision on every input. `proved/rsa` decides.
//!
//! All of it is public: keys, messages and signatures. So nothing here takes
//! care to run in constant time.

use std::fmt;

use rattle_crypto_core::rsa;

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
        let n: &[u8] = self.n.as_ref();
        if n.len() < parameters.shortest || n.len() > parameters.longest {
            return Err(Unspecified);
        }
        if rsa::verify(n, self.e.as_ref(), message, signature) {
            Ok(())
        } else {
            Err(Unspecified)
        }
    }
}
