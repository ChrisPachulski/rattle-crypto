//! UUIDs, with the names, results and errors of the `uuid` crate.

use std::fmt;
use std::str::FromStr;

use rattle_crypto_core::ids::uuid as core;

use crate::rand::random;

/// Why a text is no UUID. As in the `uuid` crate, only its message shows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Error(ErrorKind);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ErrorKind {
    Character { character: char, index: usize },
    GroupCount { count: usize },
    GroupLength { group: usize, len: usize },
    Length { len: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ErrorKind::Character { character, index } => {
                write!(f, "invalid character: found `{character}` at {index}")
            }
            ErrorKind::GroupCount { count } => {
                write!(f, "invalid group count: expected 5, found {count}")
            }
            ErrorKind::GroupLength { group, len } => {
                let expected = [8usize, 4, 4, 4, 12][*group];
                write!(
                    f,
                    "invalid group length in group {group}: expected {expected}, found {len}"
                )
            }
            ErrorKind::Length { len } => write!(f, "invalid length: found {len}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid([u8; 16]);

/// Shows a UUID as 32 digits with no hyphens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Simple(Uuid);

impl Uuid {
    /// A random (version 4, RFC 4122 variant) UUID.
    pub fn new_v4() -> Uuid {
        Uuid(core::with_version_4(random::<[u8; 16]>()))
    }

    pub const fn nil() -> Uuid {
        Uuid([0u8; 16])
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Uuid {
        Uuid(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; 16] {
        self.0
    }

    pub const fn is_nil(&self) -> bool {
        u128::from_be_bytes(self.0) == 0
    }

    /// The version's number, whatever the variant.
    pub const fn get_version_num(&self) -> usize {
        (self.0[6] >> 4) as usize
    }

    pub const fn simple(self) -> Simple {
        Simple(self)
    }

    /// Reads 32 digits, or five hyphenated groups that may be in braces or
    /// follow `urn:uuid:`. Digits and prefix may be in either case.
    pub fn parse_str(input: &str) -> Result<Uuid, Error> {
        if let Some(bytes) = core::parse(input.as_bytes()) {
            return Ok(Uuid(bytes));
        }
        // It is none. What follows only finds the error to give.
        let text = input.as_bytes();
        match text.len() {
            36 => Err(explain(input, true)),
            38 if text[0] == b'{' && text[37] == b'}' => Err(explain(&input[1..37], true)),
            45 if has_urn_prefix(text) => Err(explain(&input[9..], true)),
            _ => Err(explain(input, false)),
        }
    }

    fn write(&self, f: &mut fmt::Formatter<'_>, letter: u8) -> fmt::Result {
        let text = core::hyphenated(&self.0, letter == b'A');
        f.write_str(std::str::from_utf8(&text).unwrap_or(""))
    }
}

fn has_urn_prefix(text: &[u8]) -> bool {
    text.len() >= 9 && text[..9].eq_ignore_ascii_case(b"urn:uuid:")
}

/// Finds what is wrong with a text that didn't parse, in the `uuid` crate's
/// order: a bad character, then the number of groups, then a group's length.
/// If the length alone gave the form away, `input` is just its 36 bytes of
/// groups, and `only_groups` is set.
fn explain(input: &str, only_groups: bool) -> Error {
    let text = input.as_bytes();
    let len = text.len();
    if len == 0 || len > 45 {
        return Error(ErrorKind::Length { len });
    }
    // Where the UUID itself lies, and whether it is known to have groups.
    let (from, to, mut hyphenated) = if only_groups {
        (0usize, len, true)
    } else if len >= 2 && text[0] == b'{' && text[len - 1] == b'}' {
        (1, len - 1, true)
    } else if has_urn_prefix(text) {
        (9, len, true)
    } else {
        (0, len, false)
    };
    let mut hyphens: usize = 0;
    let mut bounds = [0usize; 4];
    for (index, character) in input.char_indices() {
        if index < from || index >= to || character.is_ascii_hexdigit() {
            continue;
        }
        if character != '-' {
            return Error(ErrorKind::Character { character, index });
        }
        hyphenated = true;
        if hyphens < 4 {
            bounds[hyphens] = index - from;
        }
        hyphens += 1;
    }
    if !hyphenated {
        return Error(ErrorKind::Length { len });
    }
    if hyphens != 4 {
        return Error(ErrorKind::GroupCount { count: hyphens + 1 });
    }
    let starts = [0usize, 9, 14, 19, 24];
    for group in 0..4usize {
        if bounds[group] != starts[group + 1] - 1 {
            let len = bounds[group] - starts[group];
            return Error(ErrorKind::GroupLength { group, len });
        }
    }
    Error(ErrorKind::GroupLength {
        group: 4,
        len: len - 24,
    })
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'a')
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'a')
    }
}

impl fmt::LowerHex for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'a')
    }
}

impl fmt::UpperHex for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, b'A')
    }
}

impl fmt::Display for Simple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = core::simple(self.0.as_bytes(), false);
        f.write_str(std::str::from_utf8(&text).unwrap_or(""))
    }
}

impl FromStr for Uuid {
    type Err = Error;

    fn from_str(s: &str) -> Result<Uuid, Error> {
        Uuid::parse_str(s)
    }
}

impl From<Uuid> for String {
    fn from(uuid: Uuid) -> String {
        uuid.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "67e55044-10b1-426f-9247-bb680e5fe0c8";

    #[test]
    fn all_accepted_forms() {
        let id = Uuid::parse_str(TEXT).unwrap();
        assert_eq!(id.to_string(), TEXT);
        assert_eq!(id.simple().to_string(), TEXT.replace('-', ""));
        assert_eq!(id.get_version_num(), 4);
        for form in [
            TEXT.to_uppercase(),
            TEXT.replace('-', ""),
            format!("{{{TEXT}}}"),
            format!("urn:uuid:{TEXT}"),
            format!("URN:Uuid:{TEXT}"),
        ] {
            assert_eq!(Uuid::parse_str(form.as_str()), Ok(id), "{form}");
        }
    }

    #[test]
    fn messages() {
        for (text, message) in [
            ("", "invalid length: found 0"),
            ("!", "invalid character: found `!` at 0"),
            ("{}", "invalid group count: expected 5, found 1"),
            (
                "67e5504410b1426f9247bb680e5fe0c",
                "invalid length: found 31",
            ),
            (
                "67e5504410b1426f9247bb680e5fe0cg8",
                "invalid character: found `g` at 31",
            ),
            (
                "F9168C5E-CEB2-4faa-B6BF-329BF39FA1E45",
                "invalid group length in group 4: expected 12, found 13",
            ),
            (
                "F9168C5E-CEB2-4faa-BBF-329BF39FA1E4",
                "invalid group length in group 3: expected 4, found 3",
            ),
            (
                "231231212212423424324323477343246663",
                "invalid group count: expected 5, found 1",
            ),
        ] {
            assert_eq!(
                Uuid::parse_str(text).unwrap_err().to_string(),
                message,
                "{text}"
            );
        }
    }

    #[test]
    fn random_ids_are_version_4() {
        for _ in 0..200 {
            let id = Uuid::new_v4();
            assert_eq!(id.get_version_num(), 4);
            assert_eq!(id.as_bytes()[8] >> 6, 2);
            assert_eq!(Uuid::parse_str(id.to_string().as_str()), Ok(id));
        }
        assert_ne!(Uuid::new_v4(), Uuid::new_v4());
    }
}
