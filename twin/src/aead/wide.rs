// Made by tools/make_twin.py from proved/aead/src/wide.rt: change that file, not this one.
// Written for rattle-crypto, 2027-01-01, after the steps of aes.rt (rattlebell/fundamentals).

//! The steps of `aes` on four groups of four blocks at once: lane `i` of the eight vectors holds the eight planes
//! of group `i`, and every step does to each lane what the step of the same name in `aes` does to its planes.

use crate::aead::lanes::{all, and, down, or, row, turn16, turn32, up, words, xnor, xor, Row};

/// Sixteen blocks, bitsliced.
pub(crate) type WidePlanes = [Row; 8];

/// The planes of sixteen blocks, as `to_planes` of `aes` makes those of each group.
pub(crate) fn to_wide(blocks: &[u128; 16]) -> WidePlanes
{
    let (a, e) = weave(blocks[0], blocks[4], blocks[8], blocks[12]);
    let (b, f) = weave(blocks[1], blocks[5], blocks[9], blocks[13]);
    let (c, g) = weave(blocks[2], blocks[6], blocks[10], blocks[14]);
    let (d, h) = weave(blocks[3], blocks[7], blocks[11], blocks[15]);
    transpose([a, b, c, d, e, f, g, h])
}

/// The sixteen blocks of `planes`, the inverse of `to_wide`.
pub(crate) fn from_wide(planes: WidePlanes) -> [u128; 16]
{
    let [a, b, c, d, e, f, g, h] = transpose(planes);
    let first = unweave(a, e);
    let second = unweave(b, f);
    let third = unweave(c, g);
    let fourth = unweave(d, h);
    [
        first[0], second[0], third[0], fourth[0],
        first[1], second[1], third[1], fourth[1],
        first[2], second[2], third[2], fourth[2],
        first[3], second[3], third[3], fourth[3],
    ]
}

/// The bytes of one block of each group at their rows: columns 0 and 2, and columns 1 and 3.
fn weave(a: u128, b: u128, c: u128, d: u128) -> (Row, Row)
{
    let low = row(a as u64, b as u64, c as u64, d as u64);
    let high = row((a >> 64) as u64, (b >> 64) as u64, (c >> 64) as u64, (d >> 64) as u64);
    let column0 = and(low, all(0xffff_ffff));
    let column1 = down(low, 32);
    let column2 = and(high, all(0xffff_ffff));
    let column3 = down(high, 32);
    let bytes0 = spread(column0);
    let bytes1 = spread(column1);
    let bytes2 = up(spread(column2), 8);
    let bytes3 = up(spread(column3), 8);
    (or(bytes0, bytes2), or(bytes1, bytes3))
}

/// The blocks of `weave`, from its two words.
fn unweave(even: Row, odd: Row) -> [u128; 4]
{
    let column0 = gather(even);
    let column1 = gather(odd);
    let column2 = gather(down(even, 8));
    let column3 = gather(down(odd, 8));
    let low = words(or(column0, up(column1, 32)));
    let high = words(or(column2, up(column3, 32)));
    [beside(low[0], high[0]), beside(low[1], high[1]), beside(low[2], high[2]), beside(low[3], high[3])]
}

fn beside(low: u64, high: u64) -> u128
{
    low as u128 | (high as u128) << 64
}

/// Moves byte `n` of each word to byte `2 * n`, with zeros between.
#[inline(always)]
fn spread(column: Row) -> Row
{
    let moved = up(column, 16);
    let halves = and(or(column, moved), all(0x0000_ffff_0000_ffff));
    let moved_bytes = up(halves, 8);
    and(or(halves, moved_bytes), all(0x00ff_00ff_00ff_00ff))
}

/// Moves byte `2 * n` of each word to byte `n` and drops the others.
#[inline(always)]
fn gather(word: Row) -> Row
{
    let bytes = and(word, all(0x00ff_00ff_00ff_00ff));
    let moved = down(bytes, 8);
    let halves = and(or(bytes, moved), all(0x0000_ffff_0000_ffff));
    let moved_halves = down(halves, 16);
    and(or(halves, moved_halves), all(0xffff_ffff))
}

/// `transpose` of `aes` in each lane.
fn transpose(words: WidePlanes) -> WidePlanes
{
    let words = swap_across::<1>(words, 0x5555_5555_5555_5555);
    let words = swap_across::<2>(words, 0x3333_3333_3333_3333);
    swap_across::<4>(words, 0x0f0f_0f0f_0f0f_0f0f)
}

fn swap_across<const DISTANCE: usize>(mut words: WidePlanes, mask: u64) -> WidePlanes
{
    for low in 0..8 {
        if low & DISTANCE == 0 {
            let high = low + DISTANCE;
            (words[low], words[high]) = swap_bits(words[low], words[high], DISTANCE as u32, mask);
        }
    }
    words
}

/// Swaps the bits of `low` above `mask`, `shift` places up, with those of `high` under it.
#[inline(always)]
fn swap_bits(low: Row, high: Row, shift: u32, mask: u64) -> (Row, Row)
{
    let moved = down(low, shift as u64);
    let difference = and(xor(moved, high), all(mask));
    let back = up(difference, shift as u64);
    (xor(low, back), xor(high, difference))
}

/// A round key, the same in every lane, added to all blocks.
pub(crate) fn add_round_key(planes: WidePlanes, key: &[u64; 8]) -> WidePlanes
{
    let [a, b, c, d, e, f, g, h] = planes;
    [
        xor(a, all(key[0])),
        xor(b, all(key[1])),
        xor(c, all(key[2])),
        xor(d, all(key[3])),
        xor(e, all(key[4])),
        xor(f, all(key[5])),
        xor(g, all(key[6])),
        xor(h, all(key[7])),
    ]
}

/// The bits of a plane where ShiftRows takes them: row `r` turns by `4 * r` places. First rows 2 and 3 turn by 8, and
/// then rows 1 and 3 by 4.
#[inline(always)]
fn turn_rows(v: Row) -> Row
{
    let still = and(v, all(0x0000_0000_ffff_ffff));
    let fall = down(v, 8);
    let fallen = and(fall, all(0x00ff_00ff_0000_0000));
    let rise = up(v, 8);
    let risen = and(rise, all(0xff00_ff00_0000_0000));
    let most = or(still, fallen);
    let halfway = or(most, risen);
    let still = and(halfway, all(0x0000_ffff_0000_ffff));
    let fall = down(halfway, 4);
    let fallen = and(fall, all(0x0fff_0000_0fff_0000));
    let rise = up(halfway, 12);
    let risen = and(rise, all(0xf000_0000_f000_0000));
    let most = or(still, fallen);
    or(most, risen)
}

pub(crate) fn shift_rows(planes: WidePlanes) -> WidePlanes
{
    let [a, b, c, d, e, f, g, h] = planes;
    [
        turn_rows(a),
        turn_rows(b),
        turn_rows(c),
        turn_rows(d),
        turn_rows(e),
        turn_rows(f),
        turn_rows(g),
        turn_rows(h),
    ]
}

pub(crate) fn mix_columns(planes: WidePlanes) -> WidePlanes
{
    let [a, b, c, d, e, f, g, h] = planes;
    let top = xor(h, turn16(h));
    let (a, carry) = mix_plane(a, top);
    let (b, carry) = mix_plane(b, xor(carry, top));
    let (c, carry) = mix_plane(c, carry);
    let (d, carry) = mix_plane(d, xor(carry, top));
    let (e, carry) = mix_plane(e, xor(carry, top));
    let (f, carry) = mix_plane(f, carry);
    let (g, carry) = mix_plane(g, carry);
    let (h, _) = mix_plane(h, carry);
    [a, b, c, d, e, f, g, h]
}

fn mix_plane(plane: Row, doubled: Row) -> (Row, Row)
{
    let below = turn16(plane);
    let sum = xor(plane, below);
    (xor(xor(doubled, below), turn32(sum)), sum)
}

/// SubBytes on all sixteen blocks, by the gates of `substitute` in `aes`.
pub(crate) fn substitute(planes: WidePlanes) -> WidePlanes
{
    let [u7, u6, u5, u4, u3, u2, u1, u0] = planes;

    let y14 = xor(u3, u5);
    let y13 = xor(u0, u6);
    let y9 = xor(u0, u3);
    let y8 = xor(u0, u5);
    let t0 = xor(u1, u2);
    let y1 = xor(t0, u7);
    let y4 = xor(y1, u3);
    let y12 = xor(y13, y14);
    let y2 = xor(y1, u0);
    let y5 = xor(y1, u6);
    let y3 = xor(y5, y8);
    let t1 = xor(u4, y12);
    let y15 = xor(t1, u5);
    let y20 = xor(t1, u1);
    let y6 = xor(y15, u7);
    let y10 = xor(y15, t0);
    let y11 = xor(y20, y9);
    let y7 = xor(u7, y11);
    let y17 = xor(y10, y11);
    let y19 = xor(y10, y8);
    let y16 = xor(t0, y11);
    let y21 = xor(y13, y16);
    let y18 = xor(u0, y16);

    let t2 = and(y12, y15);
    let t4 = xor(and(y3, y6), t2);
    let t6 = xor(and(y4, u7), t2);
    let t7 = and(y13, y16);
    let t9 = xor(and(y5, y1), t7);
    let t11 = xor(and(y2, y7), t7);
    let t12 = and(y9, y11);
    let t14 = xor(and(y14, y17), t12);
    let t16 = xor(and(y8, y10), t12);
    let t21 = xor(xor(t4, t14), y20);
    let t22 = xor(xor(t6, t16), y19);
    let t23 = xor(xor(t9, t14), y21);
    let t24 = xor(xor(t11, t16), y18);

    let t25 = xor(t21, t22);
    let t26 = and(t21, t23);
    let t27 = xor(t24, t26);
    let t29 = xor(and(t25, t27), t22);
    let t30 = xor(t23, t24);
    let t31 = xor(t22, t26);
    let t33 = xor(and(t31, t30), t24);
    let t34 = xor(t23, t33);
    let t35 = xor(t27, t33);
    let t36 = and(t24, t35);
    let t37 = xor(t36, t34);
    let t38 = xor(t27, t36);
    let t40 = xor(t25, and(t29, t38));
    let t41 = xor(t40, t37);
    let t42 = xor(t29, t33);
    let t43 = xor(t29, t40);
    let t44 = xor(t33, t37);
    let t45 = xor(t42, t41);

    let z0 = and(t44, y15);
    let z1 = and(t37, y6);
    let z2 = and(t33, u7);
    let z3 = and(t43, y16);
    let z4 = and(t40, y1);
    let z5 = and(t29, y7);
    let z6 = and(t42, y11);
    let z7 = and(t45, y17);
    let z8 = and(t41, y10);
    let z9 = and(t44, y12);
    let z10 = and(t37, y3);
    let z11 = and(t33, y4);
    let z12 = and(t43, y13);
    let z13 = and(t40, y5);
    let z14 = and(t29, y2);
    let z15 = and(t42, y9);
    let z16 = and(t45, y14);
    let z17 = and(t41, y8);

    let t46 = xor(z15, z16);
    let t47 = xor(z10, z11);
    let t48 = xor(z5, z13);
    let t49 = xor(z9, z10);
    let t50 = xor(z2, z12);
    let t51 = xor(z2, z5);
    let t52 = xor(z7, z8);
    let t53 = xor(z0, z3);
    let t54 = xor(z6, z7);
    let t55 = xor(z16, z17);
    let t56 = xor(z12, t48);
    let t57 = xor(t50, t53);
    let t58 = xor(z4, t46);
    let t59 = xor(z3, t54);
    let t60 = xor(t46, t57);
    let t61 = xor(z14, t57);
    let t62 = xor(t52, t58);
    let t63 = xor(t49, t58);
    let t64 = xor(z4, t59);
    let t65 = xor(t61, t62);
    let t66 = xor(z1, t63);
    let t67 = xor(t64, t65);
    let s0 = xor(t59, t63);
    let s3 = xor(t53, t66);
    let s1 = xnor(t64, s3);
    let s2 = xnor(t55, t67);
    let s4 = xor(t51, t66);
    let s5 = xor(t47, t65);
    let s6 = xnor(t56, t62);
    let s7 = xnor(t48, t60);
    [s7, s6, s5, s4, s3, s2, s1, s0]
}
