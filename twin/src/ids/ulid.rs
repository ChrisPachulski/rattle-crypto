// Made by tools/make_twin.py from proved/ids/src/ulid.rt: change that file, not this one.
//! ULIDs: 128 bits as 26 digits of Crockford's base32.

/// Crockford's digits.
const ALPHABET: [u8; 32] = [
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 65, 66, 67, 68, 69, 70, 71, 72, 74, 75, 77, 78, 80, 81, 82, 83, 84,
    86, 87, 88, 89, 90,
];

/// Why a text is no ULID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Not 26 bytes.
    InvalidLength,
    /// A character that isn't in the alphabet.
    InvalidChar,
}

/// The 26 digits of a ULID's number, in upper case.
pub fn encode(ulid: u128) -> [u8; 26]
{
    let mut text = [0u8; 26];
    let mut left = ulid;
    let mut at: usize = 26;
    while at > 0 {
        at -= 1;
        text[at] = ALPHABET[(left % 32) as usize];
        left /= 32;
    }
    text
}

/// The same, from the ULID's sixteen bytes, the highest first.
pub fn encode_bytes(ulid: &[u8; 16]) -> [u8; 26]
{
    encode(u128::from_be_bytes(*ulid))
}

/// The value of a digit in either case, or 255 for any other byte.
#[inline]
fn value(c: u8) -> u8
{
    let u = if c >= 97 && c <= 122 { c - 32 } else { c };
    match u {
        48..=57 => u - 48,
        65..=72 => u - 55,
        74..=75 => u - 56,
        77..=78 => u - 57,
        80..=84 => u - 58,
        86..=90 => u - 59,
        _ => 255,
    }
}

/// The number of 26 digits in either case. They have 130 bits, of which the highest two are lost,
/// as in the `ulid` crate.
pub fn decode(text: &[u8]) -> Result<u128, DecodeError>
{
    if text.len() != 26 {
        return Err(DecodeError::InvalidLength);
    }
    let mut number: u128 = 0;
    for i in 0usize..26 {
        let digit = value(text[i]);
        if digit > 31 {
            return Err(DecodeError::InvalidChar);
        }
        number = number % 0x800_0000_0000_0000_0000_0000_0000_0000 * 32 + digit as u128;
    }
    Ok(number)
}

/// The same, as sixteen bytes, the highest first.
pub fn decode_bytes(text: &[u8]) -> Result<[u8; 16], DecodeError>
{
    match decode(text) {
        Ok(number) => Ok(number.to_be_bytes()),
        Err(error) => Err(error),
    }
}
