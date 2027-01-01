//! ULIDs: 48 bits of milliseconds and 80 random bits in 26 characters of
//! Crockford's base32, with the names and results of the `ulid` crate.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::rand::random;

pub const ULID_LEN: usize = 26;

static ALPHABET: [u8; 32] = *b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const RANDOM_MASK: u128 = (1 << 80) - 1;
const TIME_MASK: u64 = (1 << 48) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeError {
    /// Not 26 bytes.
    InvalidLength,
    /// A character that isn't in the alphabet.
    InvalidChar,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::InvalidLength => "invalid length",
            DecodeError::InvalidChar => "invalid character",
        })
    }
}

impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ulid(pub u128);

impl Ulid {
    /// A new ULID for the current time. Two of one millisecond are in no order.
    pub fn generate() -> Ulid {
        Ulid::from_datetime(SystemTime::now())
    }

    pub fn from_datetime(datetime: SystemTime) -> Ulid {
        let since = datetime
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        let millis = (since.as_millis() & u128::from(TIME_MASK)) as u64;
        Ulid::from_parts(millis, random::<u128>())
    }

    /// Keeps the low 48 bits of the time and the low 80 random bits.
    pub const fn from_parts(timestamp_ms: u64, random: u128) -> Ulid {
        Ulid((((timestamp_ms & TIME_MASK) as u128) << 80) | (random & RANDOM_MASK))
    }

    /// Reads either case. A first character above '7' loses its high bits, as
    /// in the `ulid` crate.
    pub fn from_string(encoded: &str) -> Result<Ulid, DecodeError> {
        if encoded.len() != ULID_LEN {
            return Err(DecodeError::InvalidLength);
        }
        let mut value: u128 = 0;
        for symbol in encoded.bytes() {
            let upper = symbol.to_ascii_uppercase();
            let Some(digit) = ALPHABET.iter().position(|&c| c == upper) else {
                return Err(DecodeError::InvalidChar);
            };
            value = (value << 5) | digit as u128;
        }
        Ok(Ulid(value))
    }

    pub const fn nil() -> Ulid {
        Ulid(0)
    }

    pub const fn is_nil(&self) -> bool {
        self.0 == 0
    }

    pub const fn timestamp_ms(&self) -> u64 {
        (self.0 >> 80) as u64
    }

    pub fn datetime(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.timestamp_ms())
    }

    pub const fn random(&self) -> u128 {
        self.0 & RANDOM_MASK
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Ulid {
        Ulid(u128::from_be_bytes(bytes))
    }

    pub const fn to_bytes(&self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [0u8; ULID_LEN];
        let mut value = self.0;
        for symbol in text.iter_mut().rev() {
            *symbol = ALPHABET[(value & 31) as usize];
            value >>= 5;
        }
        f.write_str(std::str::from_utf8(&text).unwrap_or(""))
    }
}

impl FromStr for Ulid {
    type Err = DecodeError;

    fn from_str(s: &str) -> Result<Ulid, DecodeError> {
        Ulid::from_string(s)
    }
}

impl From<Ulid> for String {
    fn from(ulid: Ulid) -> String {
        ulid.to_string()
    }
}

impl From<u128> for Ulid {
    fn from(value: u128) -> Ulid {
        Ulid(value)
    }
}

impl From<Ulid> for u128 {
    fn from(ulid: Ulid) -> u128 {
        ulid.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_text() {
        let id = Ulid(0x4141_4141_4141_4141_4141_4141_4141_4141);
        assert_eq!(id.to_string(), "21850M2GA1850M2GA1850M2GA1");
        assert_eq!(Ulid::from_string("21850m2ga1850M2GA1850M2GA1"), Ok(id));
        assert_eq!(Ulid(u128::MAX).to_string(), "7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert_eq!(
            Ulid::from_string("ZZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            Ok(Ulid(u128::MAX))
        );
    }

    #[test]
    fn refused_text() {
        assert_eq!(Ulid::from_string(""), Err(DecodeError::InvalidLength));
        for bad in ["I", "L", "O", "U", "[", " ", "-"] {
            let text = format!("21850M2GA1850M2GA1850M2GA{bad}");
            assert_eq!(text.parse::<Ulid>(), Err(DecodeError::InvalidChar));
        }
    }

    #[test]
    fn generated_ids_hold_the_time() {
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        };
        let before = now();
        let (a, b) = (Ulid::generate(), Ulid::generate());
        let after = now();
        assert!(before <= a.timestamp_ms() && b.timestamp_ms() <= after);
        assert_ne!(a.random(), b.random());
        assert_eq!(a.to_string().parse::<Ulid>(), Ok(a));
        assert_eq!(Ulid::from_bytes(a.to_bytes()), a);
        assert_eq!(Ulid::from_parts(a.timestamp_ms(), a.random()), a);
        assert_eq!(
            Ulid::from_datetime(a.datetime()).timestamp_ms(),
            a.timestamp_ms()
        );
    }
}
