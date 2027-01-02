// Made by tools/make_twin.py from proved/base64/src/lib.rt: change that file, not this one.
//! Base64 (RFC 4648, sections 4 and 5), proved to compute the definitions in specs/Rfc4648.antt:
//! the standard and the URL-safe alphabet, with or without padding, and decoding with the errors
//! of the base64 crate 0.23.1.
//!
//! No branch and no index depends on the data, apart from whether a text is valid, where it is
//! not, and where its padding starts. That is what the source shows; timing is not proved.

mod block;
mod vectors;

use block::{close_gaps, decode_words, encode_words, ends_from, ends_to, spread, symbols, values};
use vectors::{encode_block, encode_blocks};

/// Which padding a decoder accepts.
#[derive(Clone, Copy)]
pub enum Padding {
    /// Padding may be there, in part or whole, or not.
    Indifferent,
    /// The padded length has to be a multiple of four.
    RequireCanonical,
    /// Any padding is an error.
    RequireNone,
}

/// Why a text is refused.
#[derive(Clone, Copy)]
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

/// The characters of six bytes.
#[inline(always)]
fn encode_six(url: bool, a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> [u8; 8]
{
    let (up_63, down_62) = ends_to(url);
    let word = u64::from_be_bytes([a, b, c, d, e, f, 0u8, 0u8]);
    symbols(up_63, down_62, spread(word)).to_be_bytes()
}

/// Appends the encoding of `input`: in the URL-safe alphabet if `url`, and else in the standard
/// one, with padding if `pad`.
pub fn encode(url: bool, pad: bool, input: &[u8], out: &mut Vec<u8>)
{
    let n: usize = input.len();
    out.reserve((n / 3usize).wrapping_add(1usize).wrapping_mul(4usize));
    let mut i: usize = 0usize;
    'blocks: while n - i >= 196usize {
        let text = encode_blocks(url, &input[i..i + 196usize]);
        out.extend_from_slice(&text);
        i = i + 192usize;
    }
    'rest: while n - i >= 16usize {
        let text = encode_block(url, &input[i..i + 16usize]);
        out.extend_from_slice(&text);
        i = i + 12usize;
    }
    'words: while n - i >= 6usize {
        let text = encode_six(
            url, input[i], input[i + 1usize], input[i + 2usize], input[i + 3usize], input[i + 4usize], input[i + 5usize],
        );
        out.extend_from_slice(&text);
        i = i + 6usize;
    }
    encode_last(url, pad, input, i, out);
}

/// As `encode`, without vectors. Cargo's copy of `encode` has code for some processors that is
/// only tested, and never in this one.
#[doc(hidden)]
pub fn encode_portable(url: bool, pad: bool, input: &[u8], out: &mut Vec<u8>)
{
    let n: usize = input.len();
    let mut i: usize = 0usize;
    'blocks: while n - i >= 194usize {
        let text = encode_words(url, &input[i..i + 194usize], 32usize);
        out.extend_from_slice(&text[0usize..256usize]);
        i = i + 192usize;
    }
    // At most once.
    'rest: while n - i >= 8usize {
        let count: usize = (n - i - 2usize) / 6usize;
        let text = encode_words(url, &input[i..i + (6usize * count + 2usize)], count);
        out.extend_from_slice(&text[0usize..8usize * count]);
        i = i + 6usize * count;
    }
    'words: while n - i >= 6usize {
        let text = encode_six(
            url, input[i], input[i + 1usize], input[i + 2usize], input[i + 3usize], input[i + 4usize], input[i + 5usize],
        );
        out.extend_from_slice(&text);
        i = i + 6usize;
    }
    encode_last(url, pad, input, i, out);
}

/// Appends `text` and, if `pad`, one padding character or two.
fn put(text: &[u8], pad: bool, two: bool, out: &mut Vec<u8>)
{
    out.extend_from_slice(text);
    if pad {
        out.push(61u8);
        if two {
            out.push(61u8);
        }
    }
}

/// The ends of one to five bytes. The bytes that aren't there are 0, which leaves the unused bits
/// of the last character 0.
fn encode_one(url: bool, pad: bool, a: u8, out: &mut Vec<u8>)
{
    let text = encode_six(url, a, 0u8, 0u8, 0u8, 0u8, 0u8);
    put(&text[0usize..2usize], pad, true, out);
}

fn encode_two(url: bool, pad: bool, a: u8, b: u8, out: &mut Vec<u8>)
{
    let text = encode_six(url, a, b, 0u8, 0u8, 0u8, 0u8);
    put(&text[0usize..3usize], pad, false, out);
}

fn encode_three(url: bool, a: u8, b: u8, c: u8, out: &mut Vec<u8>)
{
    let text = encode_six(url, a, b, c, 0u8, 0u8, 0u8);
    put(&text[0usize..4usize], false, false, out);
}

fn encode_four(url: bool, pad: bool, a: u8, b: u8, c: u8, d: u8, out: &mut Vec<u8>)
{
    let text = encode_six(url, a, b, c, d, 0u8, 0u8);
    put(&text[0usize..6usize], pad, true, out);
}

fn encode_five(url: bool, pad: bool, a: u8, b: u8, c: u8, d: u8, e: u8, out: &mut Vec<u8>)
{
    let text = encode_six(url, a, b, c, d, e, 0u8);
    put(&text[0usize..7usize], pad, false, out);
}

/// Appends the encoding of what `input` has from `i` on, which is fewer than six bytes.
fn encode_last(url: bool, pad: bool, input: &[u8], i: usize, out: &mut Vec<u8>)
{
    let rest: usize = input.len() - i;
    if rest == 0usize {
        return;
    }
    if rest == 1usize {
        encode_one(url, pad, input[i], out);
        return;
    }
    if rest == 2usize {
        encode_two(url, pad, input[i], input[i + 1usize], out);
        return;
    }
    if rest == 3usize {
        encode_three(url, input[i], input[i + 1usize], input[i + 2usize], out);
        return;
    }
    if rest == 4usize {
        encode_four(url, pad, input[i], input[i + 1usize], input[i + 2usize], input[i + 3usize], out);
        return;
    }
    encode_five(
        url, pad, input[i], input[i + 1usize], input[i + 2usize], input[i + 3usize], input[i + 4usize], out,
    );
}

/// The value of a character in the alphabet, if it is in it.
fn value(url: bool, c: u8) -> Option<u8>
{
    // The other seven bytes are `A`.
    let (word, wrong) = values(ends_from(url), 0x4141_4141_4141_4100u64 + c as u64);
    if wrong == 0u64 { Some((word & 0xffu64) as u8) } else { None }
}

/// A lone last byte that is no symbol, such as a newline, which is reported before anything else.
fn stray_last(url: bool, input: &[u8]) -> Option<DecodeError>
{
    let n: usize = input.len();
    if n % 4usize != 1usize {
        return None;
    }
    let last = input[n - 1usize];
    if last == 61u8 {
        return None;
    }
    match value(url, last) {
        Some(_) => None,
        None => Some(DecodeError::InvalidByte(n - 1usize, last)),
    }
}

/// How many words of eight characters, at most 32, leave some of `left` characters over.
fn words_before(left: usize) -> usize
{
    let count: usize = (left - 1usize) / 8usize;
    if count > 32usize { 32usize } else { count }
}

/// The bytes that `input` encodes, in the URL-safe alphabet if `url` and else in the standard one,
/// or why it encodes none.
pub fn decode(url: bool, mode: Padding, input: &[u8]) -> Result<Vec<u8>, DecodeError>
{
    let n: usize = input.len();
    if let Some(error) = stray_last(url, input) {
        return Err(error);
    }
    let mut out: Vec<u8> = Vec::with_capacity(n / 4usize * 3usize + 3usize);
    let mut i: usize = 0usize;
    // Where a symbol is wrong, the plain loop below finds it.
    'blocks: while n - i > 256usize {
        let (bytes, wrong) = decode_words(url, &input[i..i + 256usize], 32usize);
        if wrong != 0u64 {
            break;
        }
        out.extend_from_slice(&bytes[0usize..192usize]);
        i = i + 256usize;
    }
    'rest: while n - i > 8usize {
        let count: usize = words_before(n - i);
        let (bytes, wrong) = decode_words(url, &input[i..i + 8usize * count], count);
        if wrong != 0u64 {
            break;
        }
        out.extend_from_slice(&bytes[0usize..6usize * count]);
        i = i + 8usize * count;
    }
    'groups: while n - i > 4usize {
        match full_group(url, i, input[i], input[i + 1usize], input[i + 2usize], input[i + 3usize]) {
            Ok(bytes) => out.extend_from_slice(&bytes),
            Err(error) => return Err(error),
        }
        i = i + 4usize;
    }
    decode_end(url, mode, input, i, out)
}

/// The three bytes of four characters, if all of them are symbols.
#[inline(always)]
fn group_at_once(url: bool, c0: u8, c1: u8, c2: u8, c3: u8) -> Option<[u8; 3]>
{
    // The other four bytes are `A`.
    let (word, wrong) = values(ends_from(url), u64::from_le_bytes([c0, c1, c2, c3, 65u8, 65u8, 65u8, 65u8]));
    if wrong != 0u64 {
        return None;
    }
    let bytes = close_gaps(word).to_le_bytes();
    Some([bytes[0usize], bytes[1usize], bytes[2usize]])
}

/// As `decode_last`, which is left all that isn't three or four symbols, and every error.
#[inline(always)]
fn decode_end(url: bool, mode: Padding, input: &[u8], n: usize, out: Vec<u8>) -> Result<Vec<u8>, DecodeError>
{
    let count: usize = input.len() - n;
    if count == 4usize {
        if let Some(bytes) = group_at_once(url, input[n], input[n + 1usize], input[n + 2usize], input[n + 3usize]) {
            let mut out = out;
            out.extend_from_slice(&bytes);
            return Ok(out);
        }
    } else if count == 3usize && padded(mode, 3u8, 0u8) {
        if let Some(bytes) = group_at_once(url, input[n], input[n + 1usize], input[n + 2usize], 65u8) {
            // The unused bits have to be 0.
            if bytes[2usize] == 0u8 {
                let mut out = out;
                out.extend_from_slice(&bytes[0usize..2usize]);
                return Ok(out);
            }
        }
    }
    decode_last(url, mode, input, n, out)
}

/// The three bytes of four characters at offset `n`, or the first of them that is no symbol.
fn full_group(url: bool, n: usize, c0: u8, c1: u8, c2: u8, c3: u8) -> Result<[u8; 3], DecodeError>
{
    let v0: u8 = match value(url, c0) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n, c0)) };
    let v1: u8 = match value(url, c1) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 1usize, c1)) };
    let v2: u8 = match value(url, c2) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 2usize, c2)) };
    let v3: u8 = match value(url, c3) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 3usize, c3)) };
    Ok([v0 * 4u8 + v1 / 16u8, v1 % 16u8 * 16u8 + v2 / 4u8, v2 % 4u8 * 64u8 + v3])
}

/// Whether `mode` accepts `there` padding characters after `count` symbols of a last group.
fn padded(mode: Padding, count: u8, there: u8) -> bool
{
    match mode {
        Padding::Indifferent => true,
        Padding::RequireCanonical => count + there == 4u8,
        Padding::RequireNone => there == 0u8,
    }
}

/// The end of a text in two symbols at offset `n` and `there` padding characters.
fn end2(mode: Padding, n: usize, c1: u8, v0: u8, v1: u8, there: u8, out: Vec<u8>) -> Result<Vec<u8>, DecodeError>
{
    if !padded(mode, 2u8, there) {
        return Err(DecodeError::InvalidPadding);
    }
    if v1 % 16u8 != 0u8 {
        return Err(DecodeError::InvalidLastSymbol { offset: n + 1usize, symbol: c1, symbol_value: v1 });
    }
    let mut out = out;
    out.push(v0 * 4u8 + v1 / 16u8);
    Ok(out)
}

/// The same after three symbols.
fn end3(mode: Padding, n: usize, c2: u8, v0: u8, v1: u8, v2: u8, there: u8, out: Vec<u8>) -> Result<Vec<u8>, DecodeError>
{
    if !padded(mode, 3u8, there) {
        return Err(DecodeError::InvalidPadding);
    }
    if v2 % 4u8 != 0u8 {
        return Err(DecodeError::InvalidLastSymbol { offset: n + 2usize, symbol: c2, symbol_value: v2 });
    }
    let mut out = out;
    out.extend_from_slice(&[v0 * 4u8 + v1 / 16u8, v1 % 16u8 * 16u8 + v2 / 4u8]);
    Ok(out)
}

/// Appends the bytes of the last characters of `input`, which are those from `n` on and at most
/// four.
fn decode_last(url: bool, mode: Padding, input: &[u8], n: usize, out: Vec<u8>) -> Result<Vec<u8>, DecodeError>
{
    let count: usize = input.len() - n;
    if count == 0usize {
        return Ok(out);
    }
    let c0 = input[n];
    let v0: u8 = match value(url, c0) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n, c0)) };
    if count == 1usize {
        return Err(DecodeError::InvalidLength(n + 1usize));
    }
    let c1 = input[n + 1usize];
    let v1: u8 = match value(url, c1) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 1usize, c1)) };
    if count == 2usize {
        return end2(mode, n, c1, v0, v1, 0u8, out);
    }
    let c2 = input[n + 2usize];
    if c2 == 61u8 {
        if count == 3usize {
            return end2(mode, n, c1, v0, v1, 1u8, out);
        }
        if input[n + 3usize] == 61u8 {
            return end2(mode, n, c1, v0, v1, 2u8, out);
        }
        return Err(DecodeError::InvalidByte(n + 2usize, 61u8));
    }
    let v2: u8 = match value(url, c2) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 2usize, c2)) };
    if count == 3usize {
        return end3(mode, n, c2, v0, v1, v2, 0u8, out);
    }
    let c3 = input[n + 3usize];
    if c3 == 61u8 {
        return end3(mode, n, c2, v0, v1, v2, 1u8, out);
    }
    let v3: u8 = match value(url, c3) { Some(v) => v, None => return Err(DecodeError::InvalidByte(n + 3usize, c3)) };
    let mut out = out;
    out.extend_from_slice(&[v0 * 4u8 + v1 / 16u8, v1 % 16u8 * 16u8 + v2 / 4u8, v2 % 4u8 * 64u8 + v3]);
    Ok(out)
}
