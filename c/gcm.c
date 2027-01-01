// AES-256-GCM with the AES and carry-less multiply instructions, as the crates that rattle_crypto replaces
// have it. rattle_crypto has the same in Rust for processors without them, and src/kernels.rs asks
// rattle_has_aes first. No table, branch or address here depends on a key or a text.
//
// GHASH is computed as POLYVAL over reversed bytes (RFC 8452, appendix A), eight blocks to a reduction.

#include <stddef.h>
#include <stdint.h>

#if defined(__x86_64__)
#include <immintrin.h>

// Every function says itself which instructions it needs, so this file is compiled without options.
// With avx they are encoded so that a caller's half-used vector registers cost nothing.
#define NEW __attribute__((target("avx,aes,pclmul")))
#define INLINE static inline __attribute__((always_inline)) NEW

enum { ROUNDS = 14, POWERS = 8, KEYS = ROUNDS + 1 + POWERS, PIECE = 4096 };

int32_t rattle_has_aes(void) {
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx") && __builtin_cpu_supports("aes") && __builtin_cpu_supports("pclmul");
}

INLINE __m128i load(const uint8_t *from) { return _mm_loadu_si128((const __m128i *)from); }

INLINE __m128i reversed(__m128i x) {
  return _mm_shuffle_epi8(x, _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0));
}

// The next half of the key schedule: `last` is the word that is mixed in, in all four places.
INLINE __m128i next_key(__m128i key, __m128i last) {
  key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
  key = _mm_xor_si128(key, _mm_slli_si128(key, 8));
  return _mm_xor_si128(key, last);
}

INLINE __m128i encrypt(const __m128i *keys, __m128i block) {
  block = _mm_xor_si128(block, keys[0]);
  for (int i = 1; i < ROUNDS; i++) block = _mm_aesenc_si128(block, keys[i]);
  return _mm_aesenclast_si128(block, keys[ROUNDS]);
}

// A product of 256 bits, whose middle isn't added to its halves yet.
typedef struct {
  __m128i low, middle, high;
} Product;

INLINE void add_product(Product *sum, __m128i a, __m128i b) {
  sum->low = _mm_xor_si128(sum->low, _mm_clmulepi64_si128(a, b, 0x00));
  sum->high = _mm_xor_si128(sum->high, _mm_clmulepi64_si128(a, b, 0x11));
  sum->middle = _mm_xor_si128(sum->middle, _mm_clmulepi64_si128(a, b, 0x10));
  sum->middle = _mm_xor_si128(sum->middle, _mm_clmulepi64_si128(a, b, 0x01));
}

// The product over x^128, modulo x^128 + x^127 + x^126 + x^121 + 1.
INLINE __m128i reduce(Product p) {
  const __m128i poly = _mm_set_epi64x((long long)0xc200000000000000ull, 1);
  __m128i low = _mm_xor_si128(p.low, _mm_slli_si128(p.middle, 8));
  __m128i high = _mm_xor_si128(p.high, _mm_srli_si128(p.middle, 8));
  low = _mm_xor_si128(_mm_shuffle_epi32(low, 78), _mm_clmulepi64_si128(low, poly, 0x10));
  low = _mm_xor_si128(_mm_shuffle_epi32(low, 78), _mm_clmulepi64_si128(low, poly, 0x10));
  return _mm_xor_si128(high, low);
}

INLINE Product nothing(void) {
  Product p = {_mm_setzero_si128(), _mm_setzero_si128(), _mm_setzero_si128()};
  return p;
}

// Writes the 15 round keys, and then the first 8 powers of the hash key, 16 bytes each.
NEW void rattle_gcm_keys(const uint8_t *key, uint8_t *out) {
  __m128i keys[KEYS];
  keys[0] = load(key);
  keys[1] = load(key + 16);
#define EVEN(i, constant) \
  keys[i] = next_key(keys[i - 2], _mm_shuffle_epi32(_mm_aeskeygenassist_si128(keys[i - 1], constant), 0xff));
#define ODD(i) keys[i] = next_key(keys[i - 2], _mm_shuffle_epi32(_mm_aeskeygenassist_si128(keys[i - 1], 0), 0xaa));
  EVEN(2, 0x01) ODD(3) EVEN(4, 0x02) ODD(5) EVEN(6, 0x04) ODD(7) EVEN(8, 0x08) ODD(9)
  EVEN(10, 0x10) ODD(11) EVEN(12, 0x20) ODD(13) EVEN(14, 0x40)
#undef EVEN
#undef ODD

  // The hash key times x, which makes up for the reversed bits.
  __m128i h = reversed(encrypt(keys, _mm_setzero_si128()));
  __m128i carries = _mm_srai_epi32(h, 31);
  __m128i over = _mm_shuffle_epi32(carries, 0xff);
  __m128i up = _mm_slli_si128(_mm_srli_epi32(h, 31), 4);
  h = _mm_or_si128(_mm_slli_epi32(h, 1), up);
  h = _mm_xor_si128(h, _mm_and_si128(over, _mm_set_epi64x((long long)0xc200000000000000ull, 1)));
  __m128i *powers = keys + ROUNDS + 1;
  powers[0] = h;
  for (int i = 1; i < POWERS; i++) {
    Product p = nothing();
    add_product(&p, powers[i - 1], h);
    powers[i] = reduce(p);
  }
  for (int i = 0; i < KEYS; i++) _mm_storeu_si128((__m128i *)(out + 16 * i), keys[i]);
}

INLINE void load_keys(const uint8_t *from, __m128i *keys) {
  for (int i = 0; i < KEYS; i++) keys[i] = load(from + 16 * i);
}

// Hashes `length` bytes, with zeros up to the end of the last block.
INLINE __m128i hash(const __m128i *powers, __m128i sum, const uint8_t *data, size_t length) {
  while (length >= 16 * POWERS) {
    Product p = nothing();
    add_product(&p, _mm_xor_si128(sum, reversed(load(data))), powers[POWERS - 1]);
    for (int i = 1; i < POWERS; i++) add_product(&p, reversed(load(data + 16 * i)), powers[POWERS - 1 - i]);
    sum = reduce(p);
    data += 16 * POWERS;
    length -= 16 * POWERS;
  }
  // The rest is at most 8 blocks, the last one maybe short. They share a reduction too.
  size_t blocks = (length + 15) / 16;
  if (blocks == 0) return sum;
  Product p = nothing();
  for (size_t i = 0; i < blocks; i++) {
    __m128i block;
    if (length - 16 * i >= 16) {
      block = load(data + 16 * i);
    } else {
      uint8_t last[16] = {0};
      for (size_t j = 0; j < length - 16 * i; j++) last[j] = data[16 * i + j];
      block = load(last);
    }
    block = reversed(block);
    if (i == 0) block = _mm_xor_si128(block, sum);
    add_product(&p, block, powers[blocks - 1 - i]);
  }
  return reduce(p);
}

INLINE __m128i counter_block(const uint8_t *nonce) {
  uint8_t block[16] = {0};
  for (int i = 0; i < 12; i++) block[i] = nonce[i];
  return load(block);
}

INLINE __m128i counted(__m128i nonce, uint32_t counter) {
  return _mm_or_si128(nonce, _mm_slli_si128(_mm_cvtsi32_si128((int)__builtin_bswap32(counter)), 12));
}

// Mixes the keystream from `counter` on into the text.
INLINE void crypt(const __m128i *keys, __m128i nonce, uint32_t counter, uint8_t *text, size_t length) {
  while (length >= 128) {
    __m128i b0 = _mm_xor_si128(counted(nonce, counter), keys[0]);
    __m128i b1 = _mm_xor_si128(counted(nonce, counter + 1), keys[0]);
    __m128i b2 = _mm_xor_si128(counted(nonce, counter + 2), keys[0]);
    __m128i b3 = _mm_xor_si128(counted(nonce, counter + 3), keys[0]);
    __m128i b4 = _mm_xor_si128(counted(nonce, counter + 4), keys[0]);
    __m128i b5 = _mm_xor_si128(counted(nonce, counter + 5), keys[0]);
    __m128i b6 = _mm_xor_si128(counted(nonce, counter + 6), keys[0]);
    __m128i b7 = _mm_xor_si128(counted(nonce, counter + 7), keys[0]);
    for (int i = 1; i < ROUNDS; i++) {
      __m128i key = keys[i];
      b0 = _mm_aesenc_si128(b0, key);
      b1 = _mm_aesenc_si128(b1, key);
      b2 = _mm_aesenc_si128(b2, key);
      b3 = _mm_aesenc_si128(b3, key);
      b4 = _mm_aesenc_si128(b4, key);
      b5 = _mm_aesenc_si128(b5, key);
      b6 = _mm_aesenc_si128(b6, key);
      b7 = _mm_aesenc_si128(b7, key);
    }
    __m128i *out = (__m128i *)text;
    __m128i key = keys[ROUNDS];
    _mm_storeu_si128(out, _mm_xor_si128(_mm_loadu_si128(out), _mm_aesenclast_si128(b0, key)));
    _mm_storeu_si128(out + 1, _mm_xor_si128(_mm_loadu_si128(out + 1), _mm_aesenclast_si128(b1, key)));
    _mm_storeu_si128(out + 2, _mm_xor_si128(_mm_loadu_si128(out + 2), _mm_aesenclast_si128(b2, key)));
    _mm_storeu_si128(out + 3, _mm_xor_si128(_mm_loadu_si128(out + 3), _mm_aesenclast_si128(b3, key)));
    _mm_storeu_si128(out + 4, _mm_xor_si128(_mm_loadu_si128(out + 4), _mm_aesenclast_si128(b4, key)));
    _mm_storeu_si128(out + 5, _mm_xor_si128(_mm_loadu_si128(out + 5), _mm_aesenclast_si128(b5, key)));
    _mm_storeu_si128(out + 6, _mm_xor_si128(_mm_loadu_si128(out + 6), _mm_aesenclast_si128(b6, key)));
    _mm_storeu_si128(out + 7, _mm_xor_si128(_mm_loadu_si128(out + 7), _mm_aesenclast_si128(b7, key)));
    counter += 8;
    text += 128;
    length -= 128;
  }
  while (length >= 16) {
    __m128i *out = (__m128i *)text;
    _mm_storeu_si128(out, _mm_xor_si128(_mm_loadu_si128(out), encrypt(keys, counted(nonce, counter))));
    counter += 1;
    text += 16;
    length -= 16;
  }
  if (length > 0) {
    uint8_t stream[16];
    _mm_storeu_si128((__m128i *)stream, encrypt(keys, counted(nonce, counter)));
    for (size_t i = 0; i < length; i++) text[i] ^= stream[i];
  }
}

INLINE void finish(const __m128i *keys, __m128i nonce, __m128i sum, size_t aad_length, size_t length, uint8_t *tag) {
  __m128i bits = _mm_set_epi64x((long long)((uint64_t)aad_length * 8), (long long)((uint64_t)length * 8));
  Product p = nothing();
  add_product(&p, _mm_xor_si128(sum, bits), keys[ROUNDS + 1]);
  _mm_storeu_si128((__m128i *)tag, _mm_xor_si128(reversed(reduce(p)), encrypt(keys, counted(nonce, 1))));
}

// Encrypts the text where it is, and writes its tag of 16 bytes.
NEW void rattle_gcm_seal(const uint8_t *expanded, const uint8_t *nonce_bytes, const uint8_t *aad, size_t aad_length,
                      uint8_t *text, size_t length, uint8_t *tag) {
  __m128i keys[KEYS];
  load_keys(expanded, keys);
  const __m128i *powers = keys + ROUNDS + 1;
  __m128i nonce = counter_block(nonce_bytes);
  __m128i sum = hash(powers, _mm_setzero_si128(), aad, aad_length);
  // In pieces that stay in the fastest cache until they are hashed.
  for (size_t at = 0; at < length; at += PIECE) {
    size_t size = length - at < PIECE ? length - at : PIECE;
    crypt(keys, nonce, (uint32_t)(2 + at / 16), text + at, size);
    sum = hash(powers, sum, text + at, size);
  }
  finish(keys, nonce, sum, aad_length, length, tag);
}

// Writes the tag that an encrypted text should have.
NEW void rattle_gcm_tag(const uint8_t *expanded, const uint8_t *nonce_bytes, const uint8_t *aad, size_t aad_length,
                     const uint8_t *text, size_t length, uint8_t *tag) {
  __m128i keys[KEYS];
  load_keys(expanded, keys);
  const __m128i *powers = keys + ROUNDS + 1;
  __m128i sum = hash(powers, _mm_setzero_si128(), aad, aad_length);
  sum = hash(powers, sum, text, length);
  finish(keys, counter_block(nonce_bytes), sum, aad_length, length, tag);
}

// Encrypts or decrypts the text where it is.
NEW void rattle_gcm_crypt(const uint8_t *expanded, const uint8_t *nonce_bytes, uint8_t *text, size_t length) {
  __m128i keys[KEYS];
  load_keys(expanded, keys);
  crypt(keys, counter_block(nonce_bytes), 2, text, length);
}

#else
#include <stdlib.h>

int32_t rattle_has_aes(void) { return 0; }

// Nothing calls these there, but they are named.
void rattle_gcm_keys(void) { abort(); }
void rattle_gcm_seal(void) { abort(); }
void rattle_gcm_tag(void) { abort(); }
void rattle_gcm_crypt(void) { abort(); }
#endif
