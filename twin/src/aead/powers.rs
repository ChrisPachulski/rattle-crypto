// Made by tools/make_twin.py from proved/aead/src/powers.rt: change that file, not this one.
// Written for rattle-crypto, 2027-01-01.

//! Sixteen blocks of GHASH that share one reduction.
//!
//! The first of sixteen blocks is multiplied by the sixteenth power of the hash subkey, and the last one by the first
//! power. The sum of these products is what one block after the other would give, and only the sum is reduced. Lane
//! `i` of row `g` of four vectors holds the number `4 * g + i`. The products come from integer products of words
//! with holes, as in `ghash.rt`, with no table and no branch.

use crate::aead::construction::BLOCK_LEN;
use crate::aead::ghash::{reduce, Ghash};
use crate::aead::lanes::{all, and, down, multiply, row, words, xor, Row};

/// The blocks that share a reduction.
pub(crate) const SHARED_BLOCKS: usize = 16;

/// The lower half of a word.
const LOWER_HALF: u64 = 0xffff_ffff;

/// The powers of the hash subkey.
pub(crate) struct Powers {
    subkey: u128,
    /// The lower halves of the powers, the highest power first, their higher halves, and the sums of both: the factors
    /// of Karatsuba's method.
    low: Words,
    high: Words,
    middle: Words,
}

/// Copies the powers, so they are computed once for a key.
impl Clone for Powers {

    fn clone(&self) -> Self {
        Powers { subkey: self.subkey, low: self.low.clone(), high: self.high.clone(), middle: self.middle.clone() }
    }
}

impl Powers {
    /// The powers of the hash subkey of `ghash`.
    pub(crate) fn new(ghash: &Ghash, subkey: u128) -> Self
    {
        let mut numbers = [subkey; SHARED_BLOCKS];
        for index in 1..SHARED_BLOCKS {
            numbers[15 - index] = ghash.multiplied(numbers[16 - index]);
        }
        let (low, high) = halves(&numbers);
        let middle = sums(&low, &high);
        Powers { subkey, low: Words::new(low), high: Words::new(high), middle: Words::new(middle) }
    }

    /// The hash after sixteen more blocks.
    pub(crate) fn absorb(&self, digest: u128, blocks: &[[u8; BLOCK_LEN]; SHARED_BLOCKS]) -> u128
    {
        let mut numbers: [u128; SHARED_BLOCKS] = std::array::from_fn(|index| u128::from_be_bytes(blocks[index]));
        numbers[0] ^= digest;
        let (low, high) = halves(&numbers);
        let middle = sums(&low, &high);
        let lower = self.low.sum_products(&low);
        let higher = self.high.sum_products(&high);
        let cross = self.middle.sum_products(&middle) ^ lower ^ higher;
        reduce(higher ^ cross >> 64, lower ^ cross << 64)
    }
}

/// The lower and the higher halves of sixteen numbers.
#[inline(always)]
fn halves(numbers: &[u128; SHARED_BLOCKS]) -> ([Row; 4], [Row; 4])
{
    let low = [low_halves(numbers, 0), low_halves(numbers, 1), low_halves(numbers, 2), low_halves(numbers, 3)];
    let high = [high_halves(numbers, 0), high_halves(numbers, 1), high_halves(numbers, 2), high_halves(numbers, 3)];
    (low, high)
}

/// The lower halves of the four numbers of a row.
#[inline(always)]
fn low_halves(numbers: &[u128; SHARED_BLOCKS], at: usize) -> Row
{
    row(
        numbers[4 * at] as u64,
        numbers[4 * at + 1] as u64,
        numbers[4 * at + 2] as u64,
        numbers[4 * at + 3] as u64,
    )
}

/// Their higher halves.
#[inline(always)]
fn high_halves(numbers: &[u128; SHARED_BLOCKS], at: usize) -> Row
{
    row(
        (numbers[4 * at] >> 64) as u64,
        (numbers[4 * at + 1] >> 64) as u64,
        (numbers[4 * at + 2] >> 64) as u64,
        (numbers[4 * at + 3] >> 64) as u64,
    )
}

/// The sum of each two numbers at the same place.
#[inline(always)]
fn sums(left: &[Row; 4], right: &[Row; 4]) -> [Row; 4]
{
    [xor(left[0], right[0]), xor(left[1], right[1]), xor(left[2], right[2]), xor(left[3], right[3])]
}

/// The lower 32 bits of each word.
#[inline(always)]
fn lower_words(words: &[Row; 4]) -> [Row; 4]
{
    let mask = all(LOWER_HALF);
    [and(words[0], mask), and(words[1], mask), and(words[2], mask), and(words[3], mask)]
}

/// The higher 32 bits of each word.
#[inline(always)]
fn higher_words(words: &[Row; 4]) -> [Row; 4]
{
    [down(words[0], 32), down(words[1], 32), down(words[2], 32), down(words[3], 32)]
}

/// Sixteen words of 64 bits to multiply by, as the same three factors for their own halves.
struct Words {
    words: [Row; 4],
    low: Halves,
    high: Halves,
    middle: Halves,
}

impl Clone for Words {

    fn clone(&self) -> Self {
        Words { words: self.words, low: self.low.clone(), high: self.high.clone(), middle: self.middle.clone() }
    }
}

impl Words {
    fn new(words: [Row; 4]) -> Self
    {
        let low = lower_words(&words);
        let high = higher_words(&words);
        let middle = sums(&low, &high);
        Words { words, low: Halves::new(low), high: Halves::new(high), middle: Halves::new(middle) }
    }

    /// The sum of the sixteen products as polynomials over GF(2), without carries.
    fn sum_products(&self, left: &[Row; 4]) -> u128
    {
        let low = lower_words(left);
        let high = higher_words(left);
        let middle = sums(&low, &high);
        let lower = self.low.sum_products(&low);
        let higher = self.high.sum_products(&high);
        let cross = self.middle.sum_products(&middle) ^ lower ^ higher;
        lower as u128 ^ (cross as u128) << 32 ^ (higher as u128) << 64
    }
}

/// Sixteen words of 32 bits to multiply by, with their parts, which are cut once: part `p` of a row keeps every fourth
/// bit from bit `p` on.
struct Halves {
    words: [Row; 4],
    parts: [[Row; 4]; 4],
}

impl Clone for Halves {

    fn clone(&self) -> Self {
        Halves { words: self.words, parts: self.parts }
    }
}

impl Halves {
    fn new(words: [Row; 4]) -> Self
    {
        let parts = [
            cut_every_fourth(words[0]),
            cut_every_fourth(words[1]),
            cut_every_fourth(words[2]),
            cut_every_fourth(words[3]),
        ];
        Halves { words, parts }
    }

    /// The sum of the sixteen products as polynomials over GF(2), without carries.
    ///
    /// Part `i` of one and part `j` of the other meet at the places `i + j` modulo 4. In a product at most 8 single
    /// bits fall on one place, so its carries stay in the three holes between two places, and a sum without carries
    /// can take all sixteen products before the holes are cleared.
    #[inline(never)]
    fn sum_products(&self, left: &[Row; 4]) -> u64
    {
        let first = add_products([all(0); 4], left[0], &self.parts[0]);
        let second = add_products(first, left[1], &self.parts[1]);
        let third = add_products(second, left[2], &self.parts[2]);
        let fourth = add_products(third, left[3], &self.parts[3]);
        let [a, b, c, d] = words(without_carries(&fourth));
        a ^ b ^ c ^ d
    }
}

/// Cuts each word into four parts: part `p` keeps every fourth bit from bit `p` on.
#[inline(always)]
fn cut_every_fourth(words: Row) -> [Row; 4]
{
    [
        and(words, all(0x1111_1111_1111_1111)),
        and(words, all(0x2222_2222_2222_2222)),
        and(words, all(0x4444_4444_4444_4444)),
        and(words, all(0x8888_8888_8888_8888)),
    ]
}

/// Adds the products of a row to the sums for the four places.
#[inline(always)]
fn add_products(sums: [Row; 4], left: Row, right: &[Row; 4]) -> [Row; 4]
{
    let [a, b, c, d] = cut_every_fourth(left);
    let e = right[0];
    let f = right[1];
    let g = right[2];
    let h = right[3];
    [
        add_four(sums[0], a, b, c, d, e, h, g, f),
        add_four(sums[1], a, b, c, d, f, e, h, g),
        add_four(sums[2], a, b, c, d, g, f, e, h),
        add_four(sums[3], a, b, c, d, h, g, f, e),
    ]
}

/// Adds four products of half words without carries.
#[inline(always)]
fn add_four(sum: Row, a: Row, b: Row, c: Row, d: Row, e: Row, f: Row, g: Row, h: Row) -> Row
{
    let one = xor(sum, multiply(a, e));
    let two = xor(one, multiply(b, f));
    let three = xor(two, multiply(c, g));
    xor(three, multiply(d, h))
}

/// Keeps of each sum the bits at its own places, which drops the carries, and adds the four sums.
#[inline(always)]
fn without_carries(sums: &[Row; 4]) -> Row
{
    let place0 = and(sums[0], all(0x1111_1111_1111_1111));
    let place1 = and(sums[1], all(0x2222_2222_2222_2222));
    let place2 = and(sums[2], all(0x4444_4444_4444_4444));
    let place3 = and(sums[3], all(0x8888_8888_8888_8888));
    xor(xor(xor(place0, place1), place2), place3)
}
