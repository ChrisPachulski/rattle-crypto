// Made by tools/make_twin.py from proved/sha256/src/stream.rt: change that file, not this one.
//! The buffer of an unfinished block, and the padding of the last one (FIPS 180-4 §5.1.1).

use crate::sha256::compress::compress;

/// Takes `data` after the `filled` bytes that `block` holds, and returns how many it holds then.
/// Whole blocks go to the compression function straight from `data`.
pub fn absorb(state: &mut [u32; 8], block: &mut [u8; 64], filled: usize, data: &[u8]) -> usize
{
    let room = 64 - filled;
    if data.len() < room {
        let end = filled + data.len();
        block[filled..end].copy_from_slice(data);
        return end;
    }
    let mut rest = data;
    if filled != 0 {
        block[filled..64].copy_from_slice(&data[..room]);
        compress(state, block);
        rest = &data[room..];
    }
    let whole = rest.len() / 64 * 64;
    compress(state, &rest[..whole]);
    let left = rest.len() - whole;
    block[..left].copy_from_slice(&rest[whole..]);
    left
}

/// Pads and hashes the last `filled` bytes of a message of `length` bytes.
pub fn finish(state: [u32; 8], block: &[u8; 64], filled: usize, length: u64) -> [u8; 32]
{
    let end: usize = if filled < 56 { 64 } else { 128 };
    let mut last = [0u8; 128];
    last[..filled].copy_from_slice(&block[..filled]);
    last[filled] = 0x80;
    last[end - 8..end].copy_from_slice(&length.wrapping_mul(8).to_be_bytes());
    let mut state = state;
    compress(&mut state, &last[..end]);
    bytes(state)
}

/// The words as big-endian bytes, §3.1.
fn bytes(words: [u32; 8]) -> [u8; 32]
{
    let mut out = [0u8; 32];
    for i in 0usize..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&words[i].to_be_bytes());
    }
    out
}
