//! BLAKE2s (RFC 7693) without a key, with the names of the `blake2` crate.

use rattle_crypto_core::blake2s;

use digest::{InvalidBufferSize, InvalidOutputSize, Update, VariableOutput};

pub mod digest {
    //! The traits and errors that `blake2::digest` has.

    use std::fmt;

    /// Longer than the hash's longest output.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InvalidOutputSize;

    impl fmt::Display for InvalidOutputSize {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("invalid output size")
        }
    }

    impl std::error::Error for InvalidOutputSize {}

    /// Not the length that the hash was made for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct InvalidBufferSize;

    impl fmt::Display for InvalidBufferSize {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("invalid buffer length")
        }
    }

    impl std::error::Error for InvalidBufferSize {}

    pub trait Update {
        fn update(&mut self, data: &[u8]);
    }

    pub trait VariableOutput: Sized {
        fn new(output_size: usize) -> Result<Self, InvalidOutputSize>;
        fn output_size(&self) -> usize;
        fn finalize_variable(self, out: &mut [u8]) -> Result<(), InvalidBufferSize>;
    }
}

/// BLAKE2s with an output of 0 to 32 bytes, which `proved/blake2s` computes. The length is part
/// of the hash, so a short output isn't the start of a long one.
#[derive(Clone)]
pub struct Blake2sVar(blake2s::Blake2s);

impl VariableOutput for Blake2sVar {
    fn new(output_size: usize) -> Result<Blake2sVar, InvalidOutputSize> {
        match blake2s::Blake2s::new(output_size) {
            Some(hash) => Ok(Blake2sVar(hash)),
            None => Err(InvalidOutputSize),
        }
    }

    fn output_size(&self) -> usize {
        self.0.output_size()
    }

    fn finalize_variable(self, out: &mut [u8]) -> Result<(), InvalidBufferSize> {
        if self.0.finalize_into(out) {
            Ok(())
        } else {
            Err(InvalidBufferSize)
        }
    }
}

impl Update for Blake2sVar {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode;

    fn hash(data: &[u8], len: usize) -> Vec<u8> {
        let mut h = Blake2sVar::new(len).unwrap();
        h.update(data);
        let mut out = vec![0u8; len];
        h.finalize_variable(out.as_mut_slice()).unwrap();
        out
    }

    /// RFC 7693, appendix B.
    #[test]
    fn rfc_7693_abc() {
        assert_eq!(
            encode(hash(b"abc", 32).as_slice()),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }

    #[test]
    fn output_sizes() {
        assert!(Blake2sVar::new(33).is_err());
        let four = Blake2sVar::new(4).unwrap();
        assert_eq!(four.output_size(), 4);
        assert_eq!(
            four.clone().finalize_variable(&mut [0u8; 5]),
            Err(InvalidBufferSize)
        );
        assert_eq!(four.finalize_variable(&mut [0u8; 4]), Ok(()));
    }
}
