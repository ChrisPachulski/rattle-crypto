// Made by tools/make_twin.py from proved/base64/src/block.rt: change that file, not this one.
//! Base64 on words: eight symbols at a time in the bytes of a `u64`, without a table or a branch
//! on the data, and 32 such words at a time in loops that compilers turn into vectors.

/// How many words the blocks have.
const WORDS: usize = 32;

// ---- Pieces

/// 0x80 in each byte of `s` that reaches 0x80 with `a` added and not with `b`.
#[inline(always)]
fn range(s: u64, a: u64, b: u64) -> u64
{
    (s.wrapping_add(a) ^ s.wrapping_add(b)) & 0x8080_8080_8080_8080u64
}

/// 0x80 in each byte of `x` that reaches 0x80 with `a` added.
#[inline(always)]
fn reach(x: u64, a: u64) -> u64
{
    x.wrapping_add(a) & 0x8080_8080_8080_8080u64
}

/// The bytes of `k` where those of `r` are 0x80, and 0 where they are 0.
#[inline(always)]
fn fill(r: u64, k: u64) -> u64
{
    r.wrapping_sub(r >> 7u32) & k
}

/// The eight bytes of `input` from `at` on, the first one lowest.
#[inline(always)]
fn load_le(input: &[u8], at: usize) -> u64
{
    let b = &input[at..at + 8usize];
    u64::from_le_bytes([b[0usize], b[1usize], b[2usize], b[3usize], b[4usize], b[5usize], b[6usize], b[7usize]])
}

/// The eight bytes of `input` from `at` on, the first one highest.
#[inline(always)]
fn load_be(input: &[u8], at: usize) -> u64
{
    let b = &input[at..at + 8usize];
    u64::from_be_bytes([b[0usize], b[1usize], b[2usize], b[3usize], b[4usize], b[5usize], b[6usize], b[7usize]])
}

// ---- Encoding

/// The steps from the value 63, and back from 62, to their characters.
#[inline(always)]
pub(crate) fn ends_to(url: bool) -> (u64, u64)
{
    if url {
        (0x3131_3131_3131_3131u64, 0x0d0d_0d0d_0d0d_0d0du64)
    } else {
        (0x0303_0303_0303_0303u64, 0x0f0f_0f0f_0f0f_0f0fu64)
    }
}

/// The first six bytes of a word, highest first, as eight 6-bit values.
#[inline(always)]
pub(crate) fn spread(word: u64) -> u64
{
    let x = word >> 16u32;
    let x = ((x << 8u32) & 0x00ff_ffff_0000_0000u64) | (x & 0x0000_0000_00ff_ffffu64);
    let x = ((x << 4u32) & 0x0fff_0000_0fff_0000u64) | (x & 0x0000_0fff_0000_0fffu64);
    ((x << 2u32) & 0x3f00_3f00_3f00_3f00u64) | (x & 0x003f_003f_003f_003fu64)
}

/// The characters of eight 6-bit values.
#[inline(always)]
pub(crate) fn symbols(up_63: u64, down_62: u64, x: u64) -> u64
{
    // From 'A', step over the gaps in ASCII at 26, 52, 62 and 63.
    x.wrapping_add(0x4141_4141_4141_4141u64)
        .wrapping_add(fill(reach(x, 0x6666_6666_6666_6666u64), 0x0606_0606_0606_0606u64))
        .wrapping_add(fill(reach(x, 0x4141_4141_4141_4141u64), up_63))
        .wrapping_sub(fill(reach(x, 0x4c4c_4c4c_4c4c_4c4cu64), 0x4b4b_4b4b_4b4b_4b4bu64))
        .wrapping_sub(fill(reach(x, 0x4242_4242_4242_4242u64), down_62))
}

/// The characters of the first `6 * count` bytes of `input`, which has two more to read, in the
/// first `8 * count` of the result. It is inlined, so that compilers see a count that is a number
/// and turn the loops into vectors.
#[inline(always)]
pub(crate) fn encode_words(url: bool, input: &[u8], count: usize) -> [u8; 256]
{
    let (up_63, down_62) = ends_to(url);
    let mut words = [0u64; WORDS];
    let mut k: usize = 0usize;
    'map: while k < count {
        words[k] = symbols(up_63, down_62, spread(load_be(input, 6usize * k)));
        k = k + 1usize;
    }
    let mut text = [0u8; 256];
    let mut j: usize = 0usize;
    'store: while j < count {
        text[8usize * j..8usize * j + 8usize].copy_from_slice(&words[j].to_be_bytes());
        j = j + 1usize;
    }
    text
}

// ---- Decoding

/// What finds the symbols for 62 and 63: for each, two numbers for `range`, and the step to its
/// value modulo 64.
#[derive(Clone, Copy)]
pub(crate) struct Ends {
    from_62: u64,
    past_62: u64,
    step_62: u64,
    from_63: u64,
    past_63: u64,
    step_63: u64,
}

#[inline(always)]
pub(crate) fn ends_from(url: bool) -> Ends
{
    if url {
        Ends {
            from_62: 0x5353_5353_5353_5353u64,
            past_62: 0x5252_5252_5252_5252u64,
            step_62: 0x1111_1111_1111_1111u64,
            from_63: 0x2121_2121_2121_2121u64,
            past_63: 0x2020_2020_2020_2020u64,
            step_63: 0x2020_2020_2020_2020u64,
        }
    } else {
        Ends {
            from_62: 0x5555_5555_5555_5555u64,
            past_62: 0x5454_5454_5454_5454u64,
            step_62: 0x1313_1313_1313_1313u64,
            from_63: 0x5151_5151_5151_5151u64,
            past_63: 0x5050_5050_5050_5050u64,
            step_63: 0x1010_1010_1010_1010u64,
        }
    }
}

/// The 6-bit values of eight characters, and a number that is 0 if all of them are symbols.
#[inline(always)]
pub(crate) fn values(ends: Ends, x: u64) -> (u64, u64)
{
    let s = x & 0x7f7f_7f7f_7f7f_7f7fu64;
    let upper = range(s, 0x3f3f_3f3f_3f3f_3f3fu64, 0x2525_2525_2525_2525u64);
    let lower = range(s, 0x1f1f_1f1f_1f1f_1f1fu64, 0x0505_0505_0505_0505u64);
    let digit = range(s, 0x5050_5050_5050_5050u64, 0x4646_4646_4646_4646u64);
    let is_62 = range(s, ends.from_62, ends.past_62);
    let is_63 = range(s, ends.from_63, ends.past_63);
    let wrong = (x & 0x8080_8080_8080_8080u64)
        | ((upper | lower | digit | is_62 | is_63) ^ 0x8080_8080_8080_8080u64);
    let step = fill(upper, 0x3f3f_3f3f_3f3f_3f3fu64)
        | fill(lower, 0x3939_3939_3939_3939u64)
        | fill(digit, 0x0404_0404_0404_0404u64)
        | fill(is_62, ends.step_62)
        | fill(is_63, ends.step_63);
    (s.wrapping_add(step) & 0x3f3f_3f3f_3f3f_3f3fu64, wrong)
}

/// Six bytes, the first one lowest, from eight 6-bit values, the first one lowest.
#[inline(always)]
pub(crate) fn close_gaps(x: u64) -> u64
{
    let x = ((x & 0x003f_003f_003f_003fu64) << 6u32) | ((x & 0x3f00_3f00_3f00_3f00u64) >> 8u32);
    let x = ((x & 0x0000_0fff_0000_0fffu64) << 12u32) | ((x & 0x0fff_0000_0fff_0000u64) >> 16u32);
    let x = ((x & 0x00ff_0000_00ff_0000u64) >> 16u32)
        | (x & 0x0000_ff00_0000_ff00u64)
        | ((x & 0x0000_00ff_0000_00ffu64) << 16u32);
    (x & 0x0000_0000_00ff_ffffu64) | ((x & 0x00ff_ffff_0000_0000u64) >> 8u32)
}

/// The bytes of `8 * count` characters, in the first `6 * count` of the result, and a number that
/// is 0 if all of them are symbols. It is inlined as `encode_words` is.
#[inline(always)]
pub(crate) fn decode_words(url: bool, input: &[u8], count: usize) -> ([u8; 194], u64)
{
    let ends = ends_from(url);
    let mut words = [0u64; WORDS];
    let mut wrong: u64 = 0u64;
    let mut k: usize = 0usize;
    'map: while k < count {
        let (word, bad) = values(ends, load_le(input, 8usize * k));
        wrong = wrong | bad;
        words[k] = close_gaps(word);
        k = k + 1usize;
    }
    let mut bytes = [0u8; 194];
    let mut j: usize = 0usize;
    'store: while j < count {
        bytes[6usize * j..6usize * j + 8usize].copy_from_slice(&words[j].to_le_bytes());
        j = j + 1usize;
    }
    (bytes, wrong)
}
