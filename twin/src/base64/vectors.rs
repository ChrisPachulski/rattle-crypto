//! Encoding blocks with AVX2 or SSSE3 where the processor has them, and else with the copy of the
//! proved code in `block`.
//!
//! Not proved: tests compare it with the proved code and with the base64 crate. Only cargo builds
//! have it, as stable Rust has no `std::simd`; Rattle compiles proved/base64/src/vectors.rt.
//!
//! No branch or address depends on the data: a shuffle inside a register stands for the table.
//! Memory is only read and written as whole blocks of arrays whose length the types give. The
//! method is Wojciech Muła's and Daniel Lemire's ("Faster Base64 Encoding and Decoding using AVX2
//! Instructions", 2018); the code is our own.

use super::block::encode_words;

/// The characters of the first 192 bytes of `input`, which has 196.
#[inline]
pub(crate) fn encode_blocks(url: bool, input: &[u8]) -> [u8; 256] {
    let input: &[u8; 196] = input.try_into().expect("196 bytes");
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") {
        // SAFETY: the processor has AVX2.
        return unsafe { hardware::blocks(url, input) };
    }
    plain_blocks(url, input)
}

/// The characters of the first twelve bytes of `input`, which has 16.
#[inline]
pub(crate) fn encode_block(url: bool, input: &[u8]) -> [u8; 16] {
    let input: &[u8; 16] = input.try_into().expect("16 bytes");
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("ssse3") {
        // SAFETY: the processor has SSSE3.
        return unsafe { hardware::block(url, input) };
    }
    plain_block(url, input)
}

fn plain_blocks(url: bool, input: &[u8; 196]) -> [u8; 256] {
    encode_words(url, &input[..194], 32)
}

fn plain_block(url: bool, input: &[u8; 16]) -> [u8; 16] {
    let text = encode_words(url, &input[..14], 2);
    std::array::from_fn(|i| text[i])
}

#[cfg(target_arch = "x86_64")]
mod hardware {
    use std::arch::x86_64::*;

    /// What to add to a 6-bit value, by its class: 0 for 26 to 51, 1 to 12 for 52 to 63, and 13 for
    /// those below 26.
    const STANDARD: [u8; 16] = [71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 237, 240, 65, 0, 0];
    const URL_SAFE: [u8; 16] = [71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 239, 32, 65, 0, 0];

    /// Puts the bytes a b c of each group into a lane of 32 bits as b a c b, the first one lowest.
    const ORDER: [u8; 16] = [1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10];

    #[inline]
    #[target_feature(enable = "ssse3")]
    fn load(from: &[u8; 16]) -> __m128i {
        // SAFETY: the reference has 16 bytes to read, and loadu takes any alignment.
        unsafe { _mm_loadu_si128(from.as_ptr().cast()) }
    }

    fn steps(url: bool) -> &'static [u8; 16] {
        if url { &URL_SAFE } else { &STANDARD }
    }

    #[target_feature(enable = "ssse3")]
    pub fn block(url: bool, input: &[u8; 16]) -> [u8; 16] {
        let groups = _mm_shuffle_epi8(load(input), load(&ORDER));
        // The products shift each value to the low end of its byte: right by 10 and 6, left by 4 and 8.
        let odd = _mm_mulhi_epu16(_mm_and_si128(groups, _mm_set1_epi32(0x0fc0_fc00)), _mm_set1_epi32(0x0400_0040));
        let even = _mm_mullo_epi16(_mm_and_si128(groups, _mm_set1_epi32(0x003f_03f0)), _mm_set1_epi32(0x0100_0010));
        let values = _mm_or_si128(odd, even);
        let late = _mm_subs_epu8(values, _mm_set1_epi8(51));
        let upper = _mm_and_si128(_mm_cmpgt_epi8(_mm_set1_epi8(26), values), _mm_set1_epi8(13));
        let symbols = _mm_add_epi8(values, _mm_shuffle_epi8(load(steps(url)), _mm_or_si128(late, upper)));
        let mut text = [0u8; 16];
        // SAFETY: the array has the 16 bytes that are written, and storeu takes any alignment.
        unsafe { _mm_storeu_si128(text.as_mut_ptr().cast(), symbols) };
        text
    }

    #[target_feature(enable = "avx2")]
    pub fn blocks(url: bool, input: &[u8; 196]) -> [u8; 256] {
        let order = _mm256_broadcastsi128_si256(load(&ORDER));
        let steps = _mm256_broadcastsi128_si256(load(steps(url)));
        let mut text = [0u8; 256];
        for (j, out) in text.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            // Twelve bytes in each half. The last load, for j = 7, ends at 24 * 7 + 28 = 196.
            let part: &[u8; 28] = input[24 * j..].first_chunk().expect("28 bytes");
            let (low, high) = (part.first_chunk().expect("16 bytes"), part.last_chunk().expect("16 bytes"));
            let halves = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(load(low)), load(high));
            let groups = _mm256_shuffle_epi8(halves, order);
            let odd =
                _mm256_mulhi_epu16(_mm256_and_si256(groups, _mm256_set1_epi32(0x0fc0_fc00)), _mm256_set1_epi32(0x0400_0040));
            let even =
                _mm256_mullo_epi16(_mm256_and_si256(groups, _mm256_set1_epi32(0x003f_03f0)), _mm256_set1_epi32(0x0100_0010));
            let values = _mm256_or_si256(odd, even);
            let late = _mm256_subs_epu8(values, _mm256_set1_epi8(51));
            let upper = _mm256_and_si256(_mm256_cmpgt_epi8(_mm256_set1_epi8(26), values), _mm256_set1_epi8(13));
            let symbols = _mm256_add_epi8(values, _mm256_shuffle_epi8(steps, _mm256_or_si256(late, upper)));
            // SAFETY: the chunk has the 32 bytes that are written, and storeu takes any alignment.
            unsafe { _mm256_storeu_si256(out.as_mut_ptr().cast(), symbols) };
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every value of every two neighboring bytes, in every place of a block, in both kernels.
    #[test]
    fn as_the_proved_code() {
        let mut input = [0u8; 196];
        for pair in 0..=u16::MAX {
            let at = usize::from(pair) % 3;
            for (i, byte) in input.iter_mut().enumerate() {
                let [low, high] = pair.wrapping_add((i / 3) as u16 * 257).to_le_bytes();
                *byte = [low, high, low ^ high][(i + at) % 3];
            }
            for url in [false, true] {
                assert_eq!(encode_blocks(url, &input), plain_blocks(url, &input));
                let first = input.first_chunk().unwrap();
                assert_eq!(encode_block(url, first), plain_block(url, first));
            }
        }
    }
}
