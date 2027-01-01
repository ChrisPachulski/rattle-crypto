//! Base64 (RFC 4648), with the names, results and errors of the `base64` crate.
//!
//! Symbols are computed eight at a time in the bytes of a `u64` instead of being
//! looked up, so encoding a secret or decoding a token touches no table. Only
//! whether an input is valid, and where it is not, decides a branch.

use std::fmt;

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

        /// An alphabet that ends in two chosen symbols, and its padding rules.
        #[derive(Debug, Clone, Copy)]
        pub struct GeneralPurpose {
            pub(crate) symbol_62: u8,
            pub(crate) symbol_63: u8,
            pub(crate) encode_padding: bool,
            pub(crate) decode_padding: DecodePaddingMode,
        }

        const fn engine(
            symbol_62: u8,
            symbol_63: u8,
            encode_padding: bool,
            decode_padding: DecodePaddingMode,
        ) -> GeneralPurpose {
            GeneralPurpose {
                symbol_62,
                symbol_63,
                encode_padding,
                decode_padding,
            }
        }

        pub const STANDARD: GeneralPurpose =
            engine(b'+', b'/', true, DecodePaddingMode::RequireCanonical);
        pub const STANDARD_PAD_INDIFFERENT: GeneralPurpose =
            engine(b'+', b'/', true, DecodePaddingMode::Indifferent);
        pub const STANDARD_NO_PAD: GeneralPurpose =
            engine(b'+', b'/', false, DecodePaddingMode::RequireNone);
        pub const STANDARD_NO_PAD_INDIFFERENT: GeneralPurpose =
            engine(b'+', b'/', false, DecodePaddingMode::Indifferent);
        pub const URL_SAFE: GeneralPurpose =
            engine(b'-', b'_', true, DecodePaddingMode::RequireCanonical);
        pub const URL_SAFE_PAD_INDIFFERENT: GeneralPurpose =
            engine(b'-', b'_', true, DecodePaddingMode::Indifferent);
        pub const URL_SAFE_NO_PAD: GeneralPurpose =
            engine(b'-', b'_', false, DecodePaddingMode::RequireNone);
        pub const URL_SAFE_NO_PAD_INDIFFERENT: GeneralPurpose =
            engine(b'-', b'_', false, DecodePaddingMode::Indifferent);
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

/// `byte` in each byte of a word.
const fn each(byte: u8) -> u64 {
    byte as u64 * 0x0101_0101_0101_0101
}

/// 1 in each byte of `x` that is at least `bound`, and 0 in the others. Bytes
/// have to be below 128, and `bound` from 1 to 128.
#[inline(always)]
fn at_least(x: u64, bound: u8) -> u64 {
    (x.wrapping_add(each(128 - bound)) >> 7) & each(1)
}

/// How many words of eight symbols are decoded at once.
const WORDS: usize = 64;

#[inline(always)]
fn word_of(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The last two symbols of an alphabet, in the form in which decoding uses them.
struct LastSymbols {
    from_62: u64,
    past_62: u64,
    step_62: u64,
    from_63: u64,
    past_63: u64,
    step_63: u64,
}

impl LastSymbols {
    /// The six-bit values of eight symbols, each in its byte, and a number that
    /// is zero only if all of them are symbols.
    #[inline(always)]
    fn values(&self, x: u64) -> (u64, u64) {
        const TOP: u64 = each(0x80);
        let s = x & !TOP;
        // The top bit of each byte that lies in a range: it is at least the
        // first and not past the last. No byte is carried into the next.
        let upper = (s.wrapping_add(each(128 - b'A')) ^ s.wrapping_add(each(127 - b'Z'))) & TOP;
        let lower = (s.wrapping_add(each(128 - b'a')) ^ s.wrapping_add(each(127 - b'z'))) & TOP;
        let digit = (s.wrapping_add(each(128 - b'0')) ^ s.wrapping_add(each(127 - b'9'))) & TOP;
        let is_62 = (s.wrapping_add(self.from_62) ^ s.wrapping_add(self.past_62)) & TOP;
        let is_63 = (s.wrapping_add(self.from_63) ^ s.wrapping_add(self.past_63)) & TOP;
        let wrong = (x & TOP) | ((upper | lower | digit | is_62 | is_63) ^ TOP);
        // From the top bit to the low seven, which hold a step modulo 64.
        let step = (upper.wrapping_sub(upper >> 7) & each(63))
            | (lower.wrapping_sub(lower >> 7) & each(57))
            | (digit.wrapping_sub(digit >> 7) & each(4))
            | (is_62.wrapping_sub(is_62 >> 7) & self.step_62)
            | (is_63.wrapping_sub(is_63 >> 7) & self.step_63);
        (s.wrapping_add(step) & each(63), wrong)
    }
}

/// Six bytes, in the order of memory, from eight six-bit values.
#[inline(always)]
fn close_gaps(x: u64) -> u64 {
    // Two values, and then four, with the first one highest.
    let x = ((x & 0x003f_003f_003f_003f) << 6) | ((x >> 8) & 0x003f_003f_003f_003f);
    let x = ((x & 0x0000_0fff_0000_0fff) << 12) | ((x >> 16) & 0x0000_0fff_0000_0fff);
    // The highest of these three bytes comes first.
    let x = ((x >> 16) & 0x0000_00ff_0000_00ff)
        | (x & 0x0000_ff00_0000_ff00)
        | ((x & 0x0000_00ff_0000_00ff) << 16);
    (x & 0x0000_0000_00ff_ffff) | ((x >> 8) & 0x0000_ffff_ff00_0000)
}

impl Engine for GeneralPurpose {
    fn encode<T: AsRef<[u8]>>(&self, input: T) -> String {
        let mut output = String::new();
        self.append(input.as_ref(), &mut output);
        output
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
        let symbols = input.len() / 3 * 4 + [0usize, 2, 3][input.len() % 3];
        let total = if self.encode_padding {
            input.len().div_ceil(3) * 4
        } else {
            symbols
        };
        // The bytes past the last symbol stay as padding.
        let mut text = vec![b'='; total];

        // Whole groups of six bytes, while eight can be read at once.
        let mut read: usize = 0;
        let mut written: usize = 0;
        while read + 8 <= input.len() {
            let group = &input[read..read + 8];
            let word = u64::from_be_bytes([
                group[0], group[1], group[2], group[3], group[4], group[5], group[6], group[7],
            ]);
            text[written..written + 8].copy_from_slice(&self.symbols(word).to_be_bytes());
            read += 6;
            written += 8;
        }
        while read < input.len() {
            let take = (input.len() - read).min(6);
            let mut group = [0u8; 8];
            group[..take].copy_from_slice(&input[read..read + take]);
            let encoded = self.symbols(u64::from_be_bytes(group)).to_be_bytes();
            let count = (symbols - written).min(8);
            text[written..written + count].copy_from_slice(&encoded[..count]);
            read += take;
            written += count;
        }
        output.push_str(std::str::from_utf8(text.as_slice()).unwrap_or(""));
    }

    /// The symbols of the first six bytes of a big-endian word.
    #[inline(always)]
    fn symbols(&self, word: u64) -> u64 {
        // Spread 48 bits into eight bytes of six.
        let x = word >> 16;
        let x = ((x << 8) & 0x00ff_ffff_0000_0000) | (x & 0x0000_0000_00ff_ffff);
        let x = ((x << 4) & 0x0fff_0000_0fff_0000) | (x & 0x0000_0fff_0000_0fff);
        let x = ((x << 2) & 0x3f00_3f00_3f00_3f00) | (x & 0x003f_003f_003f_003f);

        // From 'A', step over the gaps in ASCII at 26, 52, 62 and 63. A byte
        // stays below 256 and never drops below 0, so none touches the next.
        let down_62 = 58 - self.symbol_62;
        let up_63 = self.symbol_63 - (59 - down_62);
        x.wrapping_add(each(b'A'))
            .wrapping_add(at_least(x, 26).wrapping_mul(6))
            .wrapping_add(at_least(x, 63).wrapping_mul(u64::from(up_63)))
            .wrapping_sub(at_least(x, 52).wrapping_mul(75))
            .wrapping_sub(at_least(x, 62).wrapping_mul(u64::from(down_62)))
    }

    /// What `unpack` needs to know of the last two symbols.
    fn last_symbols(&self) -> LastSymbols {
        LastSymbols {
            from_62: each(128 - self.symbol_62),
            past_62: each(127 - self.symbol_62),
            // To the value modulo 64, which is all that is kept.
            step_62: each(62u8.wrapping_sub(self.symbol_62) & 63),
            from_63: each(128 - self.symbol_63),
            past_63: each(127 - self.symbol_63),
            step_63: each(63u8.wrapping_sub(self.symbol_63) & 63),
        }
    }

    fn value(&self, symbol: u8) -> Option<u8> {
        let (values, wrong) = self.last_symbols().values(each(symbol));
        if wrong == 0 { Some(values as u8) } else { None }
    }

    fn decode_bytes(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        if input.is_empty() {
            return Ok(Vec::new());
        }
        // A lone last byte that is no symbol, such as a newline, is reported
        // before anything else.
        if input.len() % 4 == 1 {
            let last = input[input.len() - 1];
            if last != b'=' && self.value(last).is_none() {
                return Err(DecodeError::InvalidByte(input.len() - 1, last));
            }
        }

        // All but the last one to four bytes have to be symbols.
        let body = (input.len() - 1) / 4 * 4;
        let mut output = vec![0u8; body / 4 * 3 + 3];
        let last_symbols = self.last_symbols();
        let mut read: usize = 0;
        let mut written: usize = 0;
        // Many words at once: the first loop has neither a branch nor a store of
        // odd length, so it runs in vectors.
        let mut words = [0u64; WORDS];
        for (from, to) in input[..body]
            .chunks_exact(WORDS * 8)
            .zip(output.chunks_exact_mut(WORDS * 6))
        {
            let mut wrong: u64 = 0;
            for (word, symbols) in words.iter_mut().zip(from.chunks_exact(8)) {
                let (values, not_symbols) = last_symbols.values(word_of(symbols));
                wrong |= not_symbols;
                *word = close_gaps(values);
            }
            if wrong != 0 {
                return Err(self.first_invalid(input, read));
            }
            for (word, bytes) in words.iter().zip(to.chunks_exact_mut(6)) {
                bytes.copy_from_slice(&word.to_le_bytes()[..6]);
            }
            read += WORDS * 8;
            written += WORDS * 6;
        }
        for (symbols, bytes) in input[read..body]
            .chunks_exact(8)
            .zip(output[written..].chunks_exact_mut(6))
        {
            let (values, wrong) = last_symbols.values(word_of(symbols));
            if wrong != 0 {
                return Err(self.first_invalid(input, read));
            }
            bytes.copy_from_slice(&close_gaps(values).to_le_bytes()[..6]);
            read += 8;
            written += 6;
        }
        if read < body {
            let mut group = [b'A'; 8];
            group[..4].copy_from_slice(&input[read..read + 4]);
            let (values, wrong) = last_symbols.values(u64::from_le_bytes(group));
            if wrong != 0 {
                return Err(self.first_invalid(input, read));
            }
            output[written..written + 3].copy_from_slice(&close_gaps(values).to_le_bytes()[..3]);
            written += 3;
        }
        let (bytes, count) = self.decode_last(&input[body..], body)?;
        output[written..written + count].copy_from_slice(&bytes[..count]);
        output.truncate(written + count);
        Ok(output)
    }

    /// The error for a group from `start` on that holds a byte that is no symbol.
    fn first_invalid(&self, input: &[u8], start: usize) -> DecodeError {
        let mut at = start;
        while self.value(input[at]).is_some() {
            at += 1;
        }
        DecodeError::InvalidByte(at, input[at])
    }

    /// Decodes the last one to four bytes, which start at offset `start`.
    fn decode_last(&self, last: &[u8], start: usize) -> Result<([u8; 3], usize), DecodeError> {
        let mut values = [0u8; 4];
        let mut count: usize = 0;
        let mut padding: usize = 0;
        for (i, &byte) in last.iter().enumerate() {
            if byte == b'=' {
                // One symbol or none can't be padded.
                if i < 2 {
                    return Err(DecodeError::InvalidByte(start + i, byte));
                }
                padding += 1;
                continue;
            }
            if padding > 0 {
                return Err(DecodeError::InvalidByte(start + count, b'='));
            }
            let Some(value) = self.value(byte) else {
                return Err(DecodeError::InvalidByte(start + i, byte));
            };
            values[count] = value;
            count += 1;
        }
        if count < 2 {
            return Err(DecodeError::InvalidLength(start + count));
        }
        let wrong = match self.decode_padding {
            DecodePaddingMode::Indifferent => false,
            DecodePaddingMode::RequireCanonical => count + padding != 4,
            DecodePaddingMode::RequireNone => padding > 0,
        };
        if wrong {
            return Err(DecodeError::InvalidPadding);
        }

        let bits = (u32::from(values[0]) << 26)
            | (u32::from(values[1]) << 20)
            | (u32::from(values[2]) << 14)
            | (u32::from(values[3]) << 8);
        let whole = count * 6 / 8;
        if bits & (u32::MAX >> (whole * 8)) != 0 {
            return Err(DecodeError::InvalidLastSymbol {
                offset: start + count - 1,
                symbol: last[count - 1],
                symbol_value: values[count - 1],
            });
        }
        let bytes = bits.to_be_bytes();
        Ok(([bytes[0], bytes[1], bytes[2]], whole))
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
                assert_eq!(engine.value(symbol), Some(value as u8));
                for place in 0..8usize {
                    let word = (value as u64) << (58 - 6 * place);
                    assert_eq!(engine.symbols(word).to_be_bytes()[place], symbol);
                }
            }
            let valid = (0..=255u8).filter(|&b| engine.value(b).is_some()).count();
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
