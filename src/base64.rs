//! Base64 (RFC 4648), with the names, results and errors of the `base64` crate.
//!
//! `proved/base64` encodes and decodes. It computes symbols instead of looking them up, so encoding
//! a secret or decoding a token touches no table in memory. Only whether an input is valid, and
//! where it is not, decides a branch. In cargo builds, processors with SSSE3 or AVX2 encode with
//! code that is tested and not proved (twin/src/base64/vectors.rs).

use std::fmt;

use rattle_crypto_core::base64 as core;

use engine::DecodePaddingMode;
use engine::general_purpose::GeneralPurpose;

pub use engine::Engine;

pub mod engine {
    //! What `base64::engine` has.

    use super::DecodeError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DecodePaddingMode {
        /// Padding may be there, in part or whole, or not.
        Indifferent,
        /// The padded length has to be a multiple of four.
        RequireCanonical,
        /// Any padding is an error.
        RequireNone,
    }

    pub trait Engine {
        fn encode<T: AsRef<[u8]>>(&self, input: T) -> String;
        /// Appends the encoding of `input` to `output`.
        fn encode_string<T: AsRef<[u8]>>(&self, input: T, output: &mut String);
        fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, DecodeError>;
    }

    pub mod general_purpose {
        //! The engines that `base64::engine::general_purpose` has.

        use super::DecodePaddingMode;

        /// One of the two alphabets, and its padding rules.
        #[derive(Debug, Clone, Copy)]
        pub struct GeneralPurpose {
            pub(crate) url_safe: bool,
            pub(crate) encode_padding: bool,
            pub(crate) decode_padding: DecodePaddingMode,
        }

        const fn engine(
            url_safe: bool,
            encode_padding: bool,
            decode_padding: DecodePaddingMode,
        ) -> GeneralPurpose {
            GeneralPurpose {
                url_safe,
                encode_padding,
                decode_padding,
            }
        }

        pub const STANDARD: GeneralPurpose =
            engine(false, true, DecodePaddingMode::RequireCanonical);
        pub const STANDARD_PAD_INDIFFERENT: GeneralPurpose =
            engine(false, true, DecodePaddingMode::Indifferent);
        pub const STANDARD_NO_PAD: GeneralPurpose =
            engine(false, false, DecodePaddingMode::RequireNone);
        pub const STANDARD_NO_PAD_INDIFFERENT: GeneralPurpose =
            engine(false, false, DecodePaddingMode::Indifferent);
        pub const URL_SAFE: GeneralPurpose =
            engine(true, true, DecodePaddingMode::RequireCanonical);
        pub const URL_SAFE_PAD_INDIFFERENT: GeneralPurpose =
            engine(true, true, DecodePaddingMode::Indifferent);
        pub const URL_SAFE_NO_PAD: GeneralPurpose =
            engine(true, false, DecodePaddingMode::RequireNone);
        pub const URL_SAFE_NO_PAD_INDIFFERENT: GeneralPurpose =
            engine(true, false, DecodePaddingMode::Indifferent);
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// An offset and the byte there that is no symbol, or misplaced padding.
    InvalidByte(usize, u8),
    /// The number of symbols can't be an encoding of whole bytes.
    InvalidLength(usize),
    /// The last symbol has bits that no encoder sets.
    InvalidLastSymbol {
        offset: usize,
        symbol: u8,
        symbol_value: u8,
    },
    /// Padding is missing or incomplete, or there though it may not be.
    InvalidPadding,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::InvalidByte(index, byte) => {
                write!(f, "Invalid symbol {byte}, offset {index}.")
            }
            DecodeError::InvalidLength(len) => write!(f, "Invalid input length: {len}"),
            DecodeError::InvalidLastSymbol {
                offset,
                symbol,
                symbol_value,
            } => write!(
                f,
                "Invalid last symbol {:#4x} ('{}') at offset {}, decoded as {:#010b}.",
                *symbol, *symbol as char, *offset, *symbol_value
            ),
            DecodeError::InvalidPadding => f.write_str("Invalid padding"),
        }
    }
}

impl fmt::Debug for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for DecodeError {}

impl Engine for GeneralPurpose {
    fn encode<T: AsRef<[u8]>>(&self, input: T) -> String {
        let mut text = Vec::new();
        core::encode(self.url_safe, self.encode_padding, input.as_ref(), &mut text);
        // It is ASCII, so nothing is ever replaced by "". Taking it over saves a copy.
        String::from_utf8(text).unwrap_or_default()
    }

    fn encode_string<T: AsRef<[u8]>>(&self, input: T, output: &mut String) {
        self.append(input.as_ref(), output);
    }

    fn decode<T: AsRef<[u8]>>(&self, input: T) -> Result<Vec<u8>, DecodeError> {
        self.decode_bytes(input.as_ref())
    }
}

impl GeneralPurpose {
    fn append(&self, input: &[u8], output: &mut String) {
        let mut text = Vec::new();
        core::encode(self.url_safe, self.encode_padding, input, &mut text);
        output.push_str(std::str::from_utf8(text.as_slice()).unwrap_or(""));
    }

    fn decode_bytes(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let padding = match self.decode_padding {
            DecodePaddingMode::Indifferent => core::Padding::Indifferent,
            DecodePaddingMode::RequireCanonical => core::Padding::RequireCanonical,
            DecodePaddingMode::RequireNone => core::Padding::RequireNone,
        };
        match core::decode(self.url_safe, padding, input) {
            Ok(bytes) => Ok(bytes),
            Err(core::DecodeError::InvalidByte(offset, byte)) => {
                Err(DecodeError::InvalidByte(offset, byte))
            }
            Err(core::DecodeError::InvalidLength(symbols)) => {
                Err(DecodeError::InvalidLength(symbols))
            }
            Err(core::DecodeError::InvalidLastSymbol {
                offset,
                symbol,
                symbol_value,
            }) => Err(DecodeError::InvalidLastSymbol {
                offset,
                symbol,
                symbol_value,
            }),
            Err(core::DecodeError::InvalidPadding) => Err(DecodeError::InvalidPadding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::engine::general_purpose::*;
    use super::*;

    /// RFC 4648, section 10.
    #[test]
    fn rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(STANDARD.encode(plain), encoded);
            assert_eq!(STANDARD.decode(encoded).unwrap(), plain.as_bytes());
            let bare = encoded.trim_end_matches('=');
            assert_eq!(URL_SAFE_NO_PAD.encode(plain), bare);
            assert_eq!(URL_SAFE_NO_PAD.decode(bare).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn every_symbol_in_every_place() {
        let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for (engine, end) in [(STANDARD_NO_PAD, "+/"), (URL_SAFE_NO_PAD, "-_")] {
            let alphabet = format!("{letters}{end}");
            for (value, symbol) in alphabet.bytes().enumerate() {
                for place in 0..8usize {
                    let word = (value as u64) << (58 - 6 * place);
                    let text = engine.encode(&word.to_be_bytes()[..6]);
                    assert_eq!(text.as_bytes()[place], symbol);
                    assert_eq!(
                        engine.decode(text.as_str()).unwrap(),
                        word.to_be_bytes()[..6]
                    );
                }
            }
            let valid = (0..=255u8)
                .filter(|&b| engine.decode([b, b'A', b'A', b'A'].as_slice()).is_ok())
                .count();
            assert_eq!(valid, 64);
        }
    }

    #[test]
    fn errors() {
        let std = |s: &str| STANDARD.decode(s).unwrap_err();
        let url = |s: &str| URL_SAFE_NO_PAD.decode(s).unwrap_err();
        assert_eq!(std("Zg"), DecodeError::InvalidPadding);
        assert_eq!(std("Zg="), DecodeError::InvalidPadding);
        assert_eq!(url("Zg=="), DecodeError::InvalidPadding);
        assert_eq!(std("Z"), DecodeError::InvalidLength(1));
        assert_eq!(std("Zm9vZ"), DecodeError::InvalidLength(5));
        assert_eq!(std("Zm9v\n"), DecodeError::InvalidByte(4, b'\n'));
        assert_eq!(std("Zm=v"), DecodeError::InvalidByte(2, b'='));
        assert_eq!(std("Zg==Zg=="), DecodeError::InvalidByte(2, b'='));
        assert_eq!(url("Zm9vZm9v+m9v"), DecodeError::InvalidByte(8, b'+'));
        let last = std("Zh==");
        assert_eq!(
            last,
            DecodeError::InvalidLastSymbol {
                offset: 1,
                symbol: b'h',
                symbol_value: 33
            }
        );
        assert_eq!(
            last.to_string(),
            "Invalid last symbol 0x68 ('h') at offset 1, decoded as 0b00100001."
        );
    }

    #[test]
    fn encode_string_appends() {
        let mut out = "x.".to_string();
        URL_SAFE_NO_PAD.encode_string([0xffu8, 0xfe].as_slice(), &mut out);
        assert_eq!(out, "x.__4");
        assert_eq!(Engine::encode(&STANDARD, vec![0xffu8, 0xfe]), "//4=");
    }
}
