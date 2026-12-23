/**
 * @file sha256.c
 * @brief SHA-256, written from scratch to FIPS 180-4.
 *
 * The message schedule, the rounds, the padding and the length field are
 * FIPS 180-4's, in the standard's order and names, quoted in the comments.
 * The words are assembled byte by byte, big-endian, so the result does not
 * depend on the host's endianness. Tested with NIST's examples and
 * the boundary lengths around the 64-byte block
 * (tests/sha256_unit_tests.c).
 */

#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <allocator.h>
#include "../include/sha256.h"

/**
 * What the library assumes about the machine. A compiler that has it otherwise
 * stops here with the message.
 */
_Static_assert(CHAR_BIT == 8, "libsha256 needs bytes of 8 bits: a block is 64 of them, and a digest 32");
_Static_assert(SIZE_MAX <= UINT64_MAX, "libsha256 needs a size_t of at most 64 bits: the length of a message is counted in an uint64_t");

/**
 * The number of schedule words per block and the number of rounds: the
 * standard's W[0..63], one word per round (FIPS 180-4, 6.2.2).
 */
#define SHA256_WORD_COUNT 16
#define SHA256_ROUND_COUNT 64

/**
 * The eight initial hash values (FIPS 180-4, 5.3.3): the first 32 bits of
 * the fractional parts of the square roots of the first eight primes
 * (2, 3, 5, 7, 11, 13, 17, 19).
 */
static const uint32_t initial_hash_values[SHA256_STATE_WORDS] = {
  UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85), UINT32_C(0x3c6ef372),
  UINT32_C(0xa54ff53a), UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
  UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19),
};

/**
 * The sixty-four round constants (FIPS 180-4, 4.2.2): the first 32 bits of
 * the fractional parts of the cube roots of the first sixty-four primes
 * (2, 3, 5, ..., 311).
 */
static const uint32_t round_constants[SHA256_ROUND_COUNT] = {
  UINT32_C(0x428a2f98), UINT32_C(0x71374491), UINT32_C(0xb5c0fbcf),
  UINT32_C(0xe9b5dba5), UINT32_C(0x3956c25b), UINT32_C(0x59f111f1),
  UINT32_C(0x923f82a4), UINT32_C(0xab1c5ed5), UINT32_C(0xd807aa98),
  UINT32_C(0x12835b01), UINT32_C(0x243185be), UINT32_C(0x550c7dc3),
  UINT32_C(0x72be5d74), UINT32_C(0x80deb1fe), UINT32_C(0x9bdc06a7),
  UINT32_C(0xc19bf174), UINT32_C(0xe49b69c1), UINT32_C(0xefbe4786),
  UINT32_C(0x0fc19dc6), UINT32_C(0x240ca1cc), UINT32_C(0x2de92c6f),
  UINT32_C(0x4a7484aa), UINT32_C(0x5cb0a9dc), UINT32_C(0x76f988da),
  UINT32_C(0x983e5152), UINT32_C(0xa831c66d), UINT32_C(0xb00327c8),
  UINT32_C(0xbf597fc7), UINT32_C(0xc6e00bf3), UINT32_C(0xd5a79147),
  UINT32_C(0x06ca6351), UINT32_C(0x14292967), UINT32_C(0x27b70a85),
  UINT32_C(0x2e1b2138), UINT32_C(0x4d2c6dfc), UINT32_C(0x53380d13),
  UINT32_C(0x650a7354), UINT32_C(0x766a0abb), UINT32_C(0x81c2c92e),
  UINT32_C(0x92722c85), UINT32_C(0xa2bfe8a1), UINT32_C(0xa81a664b),
  UINT32_C(0xc24b8b70), UINT32_C(0xc76c51a3), UINT32_C(0xd192e819),
  UINT32_C(0xd6990624), UINT32_C(0xf40e3585), UINT32_C(0x106aa070),
  UINT32_C(0x19a4c116), UINT32_C(0x1e376c08), UINT32_C(0x2748774c),
  UINT32_C(0x34b0bcb5), UINT32_C(0x391c0cb3), UINT32_C(0x4ed8aa4a),
  UINT32_C(0x5b9cca4f), UINT32_C(0x682e6ff3), UINT32_C(0x748f82ee),
  UINT32_C(0x78a5636f), UINT32_C(0x84c87814), UINT32_C(0x8cc70208),
  UINT32_C(0x90befffa), UINT32_C(0xa4506ceb), UINT32_C(0xbef9a3f7),
  UINT32_C(0xc67178f2),
};

/**
 * The lowercase hex digits, for sha256_to_hex: the convention of sha256sum
 * and of the other standard tools.
 */
static const char hex_digits[] = "0123456789abcdef";

/**
 * Rotate value right by bit_count bits, the ROTR of FIPS 180-4, 3.2.
 *
 * Formula: rotr(x, k) = (x >> k) | (x << (32 - k)).
 *
 * @param uint32_t value
 *   The value to rotate.
 * @param unsigned bit_count
 *   The rotation width, in bits.
 *
 * @return uint32_t
 *   The rotated value.
 */
static uint32_t rotate_right(uint32_t value, unsigned bit_count) {
  // The two shifted halves, then their union.
  uint32_t shifted_down = value >> bit_count;
  uint32_t shifted_up = value << (32 - bit_count);
  uint32_t rotated = shifted_down | shifted_up;
  return rotated;
}

/**
 * Read a 32-bit word from four bytes, big-endian: the first byte is the most
 * significant (FIPS 180-4, 3.1).
 *
 * @param const uint8_t *bytes
 *   The four bytes to read.
 *
 * @return uint32_t
 *   The word.
 */
static uint32_t read_big_endian_u32(const uint8_t *bytes) {
  // The four bytes, each in its place.
  uint32_t most_significant = ((uint32_t)bytes[0]) << 24;
  uint32_t second = ((uint32_t)bytes[1]) << 16;
  uint32_t third = ((uint32_t)bytes[2]) << 8;
  uint32_t least_significant = ((uint32_t)bytes[3]);
  uint32_t word = most_significant | second | third | least_significant;
  return word;
}

/**
 * Write a 32-bit word into four bytes, big-endian: the most significant byte
 * first (FIPS 180-4, 3.1).
 *
 * @param uint8_t *bytes
 *   Where the four bytes are written.
 * @param uint32_t value
 *   The word to write.
 */
static void write_big_endian_u32(uint8_t *bytes, uint32_t value) {
  // Each byte is eight bits of the word, shifted down, most significant
  // first.
  bytes[0] = (uint8_t)(value >> 24);
  bytes[1] = (uint8_t)((value >> 16) & UINT32_C(0xFF));
  bytes[2] = (uint8_t)((value >> 8) & UINT32_C(0xFF));
  bytes[3] = (uint8_t)(value & UINT32_C(0xFF));
}

/**
 * Fill the context with the initial state (FIPS 180-4, 5.3.3): the eight
 * hash values, an empty block and no bytes yet. sha256_create calls it, and
 * sha256_final calls it after the digest, so one hasher serves many
 * messages.
 *
 * @param struct sha256 *ctx
 *   The context to fill; the callers have checked it is not NULL.
 */
static void init_state(struct sha256 *ctx) {
  // The eight state words.
  for (size_t i = 0; i < SHA256_STATE_WORDS; i++) {
    ctx->state[i] = initial_hash_values[i];
  }

  // The empty block and the zero total.
  ctx->block_length = 0;
  ctx->total_length = 0;
}

/**
 * The message schedule W of FIPS 180-4, 6.2.2, step 1: the block's 64 words.
 *
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The 64 bytes of the block.
 * @param uint32_t schedule[SHA256_ROUND_COUNT]
 *   Where the 64 words are written.
 */
static void fill_message_schedule(const uint8_t block[SHA256_BLOCK_SIZE], uint32_t schedule[SHA256_ROUND_COUNT]) {
  // The first sixteen words: the block's bytes read big-endian (FIPS 180-4,
  // 6.2.2, step 1).
  for (size_t t = 0; t < SHA256_WORD_COUNT; t++) {
    schedule[t] = read_big_endian_u32(&block[t * 4]);
  }

  // The other forty-eight words (FIPS 180-4, 6.2.2, step 1): the standard's small
  // sigma 0 on W[t-15] (4.6), small sigma 1 on W[t-2] (4.7), then the four-term
  // sum.
  for (size_t t = SHA256_WORD_COUNT; t < SHA256_ROUND_COUNT; t++) {
    uint32_t w15 = schedule[t - 15];
    uint32_t w15_rotated_7 = rotate_right(w15, 7);
    uint32_t w15_rotated_18 = rotate_right(w15, 18);
    uint32_t sigma_0 = w15_rotated_7 ^ w15_rotated_18 ^ (w15 >> 3);

    uint32_t w2 = schedule[t - 2];
    uint32_t w2_rotated_17 = rotate_right(w2, 17);
    uint32_t w2_rotated_19 = rotate_right(w2, 19);
    uint32_t sigma_1 = w2_rotated_17 ^ w2_rotated_19 ^ (w2 >> 10);

    schedule[t] = schedule[t - 16] + sigma_0 + schedule[t - 7] + sigma_1;
  }
}

/**
 * One block of the message: the compression function of FIPS 180-4, 6.2.2.
 *
 * @param struct sha256 *ctx
 *   The context whose state the block updates.
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The 64 bytes of the block.
 */
static void process_block(struct sha256 *ctx, const uint8_t block[SHA256_BLOCK_SIZE]) {
  // The message schedule (FIPS 180-4, 6.2.2, step 1). fill_message_schedule
  // fills it in order and reads no word before writing it, but the array
  // starts zeroed so every word is initialized from the start.
  uint32_t schedule[SHA256_ROUND_COUNT] = {0};
  fill_message_schedule(block, schedule);

  // The working variables a to h start from the state (FIPS 180-4, 6.2.2,
  // step 2).
  uint32_t a = ctx->state[0];
  uint32_t b = ctx->state[1];
  uint32_t c = ctx->state[2];
  uint32_t d = ctx->state[3];
  uint32_t e = ctx->state[4];
  uint32_t f = ctx->state[5];
  uint32_t g = ctx->state[6];
  uint32_t h = ctx->state[7];

  // The 64 rounds (FIPS 180-4, 6.2.2, step 3): T1 and T2 from the functions of
  // 4.1.2, whose numbers stand below, then the working variables shift down.
  for (size_t t = 0; t < SHA256_ROUND_COUNT; t++) {
    // The standard's capital sigma 1 of e (4.5): the exclusive or of three
    // rotations.
    uint32_t e_rotated_6 = rotate_right(e, 6);
    uint32_t e_rotated_11 = rotate_right(e, 11);
    uint32_t e_rotated_25 = rotate_right(e, 25);
    uint32_t s1 = e_rotated_6 ^ e_rotated_11 ^ e_rotated_25;

    // The standard's Ch(e, f, g) (4.2): f where e's bit is 1, g where it is 0.
    uint32_t ch = (e & f) ^ ((~e) & g);

    // The standard's T1.
    uint32_t t1 = h + s1 + ch + round_constants[t] + schedule[t];

    // The standard's capital sigma 0 of a (4.4): the exclusive or of three
    // rotations.
    uint32_t a_rotated_2 = rotate_right(a, 2);
    uint32_t a_rotated_13 = rotate_right(a, 13);
    uint32_t a_rotated_22 = rotate_right(a, 22);
    uint32_t s0 = a_rotated_2 ^ a_rotated_13 ^ a_rotated_22;

    // The standard's Maj(a, b, c) (4.3): the majority of the three values' bits.
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);

    // The standard's T2.
    uint32_t t2 = s0 + maj;

    // The working variables shift down, e and a take the standard's sums
    // (FIPS 180-4, 6.2.2, step 3).
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  // The state adds the working variables (FIPS 180-4, 6.2.2, step 4).
  ctx->state[0] += a;
  ctx->state[1] += b;
  ctx->state[2] += c;
  ctx->state[3] += d;
  ctx->state[4] += e;
  ctx->state[5] += f;
  ctx->state[6] += g;
  ctx->state[7] += h;
}

/** {@inheritdoc} */
struct sha256 *sha256_create(void) {
  // Allocate the hasher's storage.
  struct sha256 *ctx = allocator_allocate(1, sizeof(*ctx));
  if (ctx == NULL) {
    return NULL;
  }

  // Fill every field: the state, the empty block and no bytes yet.
  init_state(ctx);

  return ctx;
}

/** {@inheritdoc} */
void sha256_destroy(struct sha256 *ctx) {
  // The hasher owns no children, and freeing NULL does nothing.
  allocator_free(ctx);
}

/** {@inheritdoc} */
int sha256_update(struct sha256 *ctx, const uint8_t *data, size_t length) {
  // A NULL context cannot take the bytes, and NULL data only stands in for
  // no bytes at all.
  if (ctx == NULL) {
    return 1;
  }
  if ((data == NULL) && (length > 0)) {
    return 1;
  }

  // No bytes to feed: the update changes nothing.
  if (length == 0) {
    return 0;
  }

  // The standard ends at 2^64 - 1 bits (FIPS 180-4, 1): past them, the total
  // and the length field would wrap to a small number, and the digest would be
  // wrong.
  if (length > (UINT64_MAX / 8) - ctx->total_length) {
    return 1;
  }

  // The running total, for the length field sha256_final appends.
  ctx->total_length += length;

  // The bytes that would fill the partial block.
  size_t fill = SHA256_BLOCK_SIZE - ctx->block_length;
  if (length < fill) {
    // The bytes fit in the partial block: copy them in and stop.
    memcpy(&ctx->block[ctx->block_length], data, length);
    ctx->block_length += length;
    return 0;
  }

  // Copy the bytes that fill the block, process it, and empty the block.
  memcpy(&ctx->block[ctx->block_length], data, fill);
  ctx->block_length = SHA256_BLOCK_SIZE;
  process_block(ctx, ctx->block);
  ctx->block_length = 0;

  // The rest, in whole blocks.
  size_t offset = fill;
  size_t remaining = length - fill;
  while (remaining >= SHA256_BLOCK_SIZE) {
    process_block(ctx, &data[offset]);
    offset += SHA256_BLOCK_SIZE;
    remaining -= SHA256_BLOCK_SIZE;
  }

  // The last partial bytes wait in the block, for the next update or final.
  memcpy(&ctx->block[0], &data[offset], remaining);
  ctx->block_length = remaining;
  return 0;
}

/** {@inheritdoc} */
int sha256_final(struct sha256 *ctx, uint8_t digest[SHA256_DIGEST_SIZE]) {
  // A NULL context has no message to finish, and a NULL digest has nowhere
  // to write the result.
  if ((ctx == NULL) || (digest == NULL)) {
    return 1;
  }

  // The padding (FIPS 180-4, 5.1.1): a 0x80 byte, then zero bytes until the
  // block holds room for the 8-byte length field at its end.
  ctx->block[ctx->block_length] = 0x80;
  ctx->block_length++;
  if (ctx->block_length > SHA256_BLOCK_SIZE - 8) {
    // The length field does not fit in this block: fill it with zeros,
    // process it, and start a new block.
    while (ctx->block_length < SHA256_BLOCK_SIZE) {
      ctx->block[ctx->block_length] = 0;
      ctx->block_length++;
    }
    process_block(ctx, ctx->block);
    ctx->block_length = 0;
  }
  while (ctx->block_length < SHA256_BLOCK_SIZE - 8) {
    ctx->block[ctx->block_length] = 0;
    ctx->block_length++;
  }

  // The message length in bits, big-endian (FIPS 180-4, 5.1.1): the total in
  // bytes times eight, in the block's last eight bytes.
  size_t length_offset = SHA256_BLOCK_SIZE - 8;
  uint64_t bit_length = ctx->total_length * UINT64_C(8);
  uint32_t high_word = (uint32_t)(bit_length >> 32);
  uint32_t low_word = (uint32_t)(bit_length & UINT64_C(0xFFFFFFFF));
  write_big_endian_u32(&ctx->block[length_offset], high_word);
  write_big_endian_u32(&ctx->block[length_offset + 4], low_word);
  process_block(ctx, ctx->block);

  // The digest: the state's eight words, big-endian (FIPS 180-4, 6.2.2).
  for (size_t i = 0; i < SHA256_STATE_WORDS; i++) {
    write_big_endian_u32(&digest[i * sizeof(uint32_t)], ctx->state[i]);
  }

  // Back to the initial state, so the same hasher can hash another message.
  init_state(ctx);

  return 0;
}

/** {@inheritdoc} */
void sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex[SHA256_HEX_SIZE]) {
  // A NULL digest has nothing to encode, and a NULL string has nowhere to
  // write it.
  if ((digest == NULL) || (hex == NULL)) {
    return;
  }

  // Two lowercase hex characters per byte: the high nibble, then the low.
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    uint8_t byte = digest[i];
    uint8_t high_nibble = (uint8_t)(byte >> 4);
    uint8_t low_nibble = (uint8_t)(byte & UINT8_C(0x0F));
    hex[i * 2] = hex_digits[high_nibble];
    hex[(i * 2) + 1] = hex_digits[low_nibble];
  }

  // The terminator: a string's block is length + 1.
  hex[SHA256_DIGEST_SIZE * 2] = '\0';
}
