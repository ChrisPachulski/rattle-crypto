// Made by tools/make_twin.py from proved/ids/src/uuid.rt: change that file, not this one.
//! The text forms of a UUID.

use crate::ids::hex::{read_hex32, write_hex};

/// Sets the version to 4 and the variant to RFC 9562's: the high four bits of byte 6 become 0100,
/// and the high two bits of byte 8 become 10. The other 122 bits stay.
pub fn with_version_4(id: [u8; 16]) -> [u8; 16]
{
    let mut id = id;
    id[6] = id[6] % 16 + 0x40;
    id[8] = id[8] % 64 + 0x80;
    id
}

/// 32 digits with no hyphens.
pub fn simple(id: &[u8; 16], upper: bool) -> [u8; 32]
{
    let mut text = [0u8; 32];
    let _fits = write_hex(id, upper, &mut text);
    text
}

/// The form with hyphens, such as 67e55044-10b1-426f-9247-bb680e5fe0c8.
pub fn hyphenated(id: &[u8; 16], upper: bool) -> [u8; 36]
{
    let [
        h0, h1, h2, h3, h4, h5, h6, h7,
        h8, h9, h10, h11, h12, h13, h14, h15,
        h16, h17, h18, h19, h20, h21, h22, h23,
        h24, h25, h26, h27, h28, h29, h30, h31,
    ] = simple(id, upper);
    [
        h0, h1, h2, h3, h4, h5, h6, h7, 45,
        h8, h9, h10, h11, 45, h12, h13, h14, h15,
        45, h16, h17, h18, h19, 45, h20, h21, h22,
        h23, h24, h25, h26, h27, h28, h29, h30, h31,
    ]
}

/// The UUID that a text stands for. It reads 32 digits, or the form with hyphens, which may be in
/// braces or follow `urn:uuid:`. Digits and prefix may be in either case.
pub fn parse(text: &[u8]) -> Option<[u8; 16]>
{
    if text.len() == 32 {
        let (digits, _rest) = text.split_first_chunk::<32>()?;
        return read_hex32(digits);
    }
    if text.len() == 36 {
        return parse_groups(text);
    }
    if text.len() == 38 {
        if text[0] == 123 && text[37] == 125 {
            return parse_groups(&text[1..37]);
        }
        return None;
    }
    if text.len() == 45 {
        let (prefix, groups) = text.split_at(9);
        if is_prefix(prefix) {
            return parse_groups(groups);
        }
    }
    None
}

#[inline]
fn to_lower(c: u8) -> u8
{
    if c >= 65 && c <= 90 { c + 32 } else { c }
}

/// Whether nine bytes are `urn:uuid:` in either case.
fn is_prefix(text: &[u8]) -> bool
{
    [
        to_lower(text[0]),
        to_lower(text[1]),
        to_lower(text[2]),
        to_lower(text[3]),
        to_lower(text[4]),
        to_lower(text[5]),
        to_lower(text[6]),
        to_lower(text[7]),
        to_lower(text[8]),
    ] == [117, 114, 110, 58, 117, 117, 105, 100, 58]
}

/// Reads the form with hyphens.
fn parse_groups(text: &[u8]) -> Option<[u8; 16]>
{
    if text[8] != 45 || text[13] != 45 || text[18] != 45 || text[23] != 45 {
        return None;
    }
    let digits = without_hyphens(text);
    read_hex32(&digits)
}

fn without_hyphens(t: &[u8]) -> [u8; 32]
{
    [
        t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7],
        t[9], t[10], t[11], t[12], t[14], t[15], t[16], t[17],
        t[19], t[20], t[21], t[22], t[24], t[25], t[26], t[27],
        t[28], t[29], t[30], t[31], t[32], t[33], t[34], t[35],
    ]
}
