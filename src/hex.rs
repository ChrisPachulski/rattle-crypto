//! Hex digits, which `proved/ids` writes.

use rattle_crypto_core::ids::hex;

/// Writes `bytes` as hex over the start of `out`, two digits a byte. `letter` is `b'a'` or `b'A'`.
pub(crate) fn write_hex(bytes: &[u8], letter: u8, out: &mut [u8]) {
    let fits = hex::write_hex(bytes, letter == b'A', out);
    debug_assert!(fits, "two digits for each byte");
}

#[cfg(test)]
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    write_hex(bytes, b'a', out.as_mut_slice());
    String::from_utf8(out).unwrap()
}

#[cfg(test)]
pub(crate) fn decode(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (b as char).to_digit(16).unwrap() as u8)
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks_exact(2).map(|d| d[0] << 4 | d[1]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_matches_format() {
        for b in 0..=255u8 {
            let mut out = [0u8; 2];
            write_hex(&[b], b'a', &mut out);
            assert_eq!(out.to_vec(), format!("{b:02x}").into_bytes());
            write_hex(&[b], b'A', &mut out);
            assert_eq!(out.to_vec(), format!("{b:02X}").into_bytes());
        }
    }
}
