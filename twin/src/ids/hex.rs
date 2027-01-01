// Made by tools/make_twin.py from proved/ids/src/hex.rt: change that file, not this one.
//! Hex digits, computed rather than looked up, so that no memory index depends on the bytes.

/// The digit of `n`, which is below 16.
#[inline]
fn digit(n: u8, upper: bool) -> u8
{
    // 1 for ten and above, 0 below.
    let high = (n + 6) / 16;
    let letters: u8 = if upper { 7 } else { 39 };
    n + 48 + high * letters
}

/// Writes `bytes` as hex digits over the start of `out`, two for each byte. If they don't fit, it
/// leaves `out` as it is and gives `false`.
pub fn write_hex(bytes: &[u8], upper: bool, out: &mut [u8]) -> bool
{
    if out.len() / 2 < bytes.len() {
        return false;
    }
    for i in 0..bytes.len() {
        let b = bytes[i];
        out[2 * i] = digit(b / 16, upper);
        out[2 * i + 1] = digit(b % 16, upper);
    }
    true
}

/// The value of a hex digit in either case, or 255 for any other byte.
#[inline]
fn value(c: u8) -> u8
{
    match c {
        48..=57 => c - 48,
        97..=102 => c - 87,
        65..=70 => c - 55,
        _ => 255,
    }
}

/// The sixteen bytes that 32 digits in either case stand for, or `None` if one isn't a digit.
pub fn read_hex32(text: &[u8; 32]) -> Option<[u8; 16]>
{
    let mut id = [0u8; 16];
    for i in 0usize..16 {
        let high = value(text[2 * i]);
        let low = value(text[2 * i + 1]);
        if high > 15 || low > 15 {
            return None;
        }
        id[i] = high * 16 + low;
    }
    Some(id)
}
