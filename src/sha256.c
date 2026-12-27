/**
 * @file sha256.c
 * @brief SHA-256, written from scratch to FIPS 180-4.
 *
 * The functions have the names of the standard, and the numbers in their comments are
 * those of its sections and formulas. The words are put together byte by byte, so the
 * result doesn't depend on the byte order of the machine.
 */

#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <allocator.h>
#include "sha256_hasher.h"

/**
 * What the library assumes about the machine. A compiler that has it otherwise
 * stops here with the message.
 */
_Static_assert(CHAR_BIT == 8, "libsha256 needs bytes of 8 bits: a block is 64 of them, and a digest 32");
_Static_assert(SIZE_MAX <= UINT64_MAX, "libsha256 needs a size_t of at most 64 bits: the length of a message is counted in an uint64_t");

/**
 * The number of words in a block, and of the rounds that a block goes through. Each round
 * has a word of the message schedule, W[0..63] (6.2.2).
 */
#define BLOCK_WORDS 16
#define ROUND_COUNT 64

/**
 * Where the length of the message stands in the last block: in its last 8 bytes (5.1.1).
 */
#define LENGTH_OFFSET (SHA256_BLOCK_SIZE - 8)

/**
 * The eight initial hash values (FIPS 180-4, 5.3.3): the first 32 bits of
 * the fractional parts of the square roots of the first eight primes
 * (2, 3, 5, 7, 11, 13, 17, 19).
 */
static const uint32_t initial_hash_values[STATE_WORDS] = {
  UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85), UINT32_C(0x3c6ef372),
  UINT32_C(0xa54ff53a), UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
  UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19),
};

/**
 * The sixty-four round constants (FIPS 180-4, 4.2.2): the first 32 bits of
 * the fractional parts of the cube roots of the first sixty-four primes
 * (2, 3, 5, ..., 311).
 */
static const uint32_t round_constants[ROUND_COUNT] = {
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
 * The digits of a digest's text, in lowercase as sha256sum writes them.
 */
static const char hex_digits[] = "0123456789abcdef";

/**
 * The working variables of the rounds, a to h (6.2.2). The standard shows them with these
 * letters only.
 */
struct working_variables {
  /**
   * The variable a.
   *
   * @var uint32_t a.
   */
  uint32_t a;

  /**
   * The variable b.
   *
   * @var uint32_t b.
   */
  uint32_t b;

  /**
   * The variable c.
   *
   * @var uint32_t c.
   */
  uint32_t c;

  /**
   * The variable d.
   *
   * @var uint32_t d.
   */
  uint32_t d;

  /**
   * The variable e.
   *
   * @var uint32_t e.
   */
  uint32_t e;

  /**
   * The variable f.
   *
   * @var uint32_t f.
   */
  uint32_t f;

  /**
   * The variable g.
   *
   * @var uint32_t g.
   */
  uint32_t g;

  /**
   * The variable h.
   *
   * @var uint32_t h.
   */
  uint32_t h;
};

/**
 * Give the smaller one of two numbers.
 *
 * @param size_t first
 *   The one number.
 * @param size_t second
 *   The other number.
 *
 * @return size_t
 *   The smaller one.
 */
static size_t smaller_size(size_t first, size_t second) {
  return (first < second) ? first : second;
}

/**
 * Read a word from four bytes, the most significant one first (3.1).
 *
 * @param const uint8_t *bytes
 *   The four bytes.
 *
 * @return uint32_t
 *   The word.
 */
static uint32_t read_word(const uint8_t *bytes) {
  uint32_t first = (uint32_t)bytes[0] << 24;
  uint32_t second = (uint32_t)bytes[1] << 16;
  uint32_t third = (uint32_t)bytes[2] << 8;
  uint32_t fourth = bytes[3];
  return first | second | third | fourth;
}

/**
 * Write a word into four bytes, the most significant one first (3.1).
 *
 * @param uint8_t *bytes_out
 *   Receives the four bytes.
 * @param uint32_t word
 *   The word.
 */
static void write_word(uint8_t *bytes_out, uint32_t word) {
  bytes_out[0] = (uint8_t)(word >> 24);
  bytes_out[1] = (uint8_t)(word >> 16);
  bytes_out[2] = (uint8_t)(word >> 8);
  bytes_out[3] = (uint8_t)word;
}

/**
 * Rotate a word to the right, the standard's ROTR (3.2).
 *
 * @param uint32_t word
 *   The word.
 * @param unsigned bit_count
 *   By how many bits, from 1 to 31.
 *
 * @return uint32_t
 *   The rotated word.
 */
static uint32_t rotate_right(uint32_t word, unsigned bit_count) {
  uint32_t lower_part = word >> bit_count;
  uint32_t upper_part = word << (32 - bit_count);
  return lower_part | upper_part;
}

/**
 * Choose bits from two words: where a bit of x is 1, the one of y, otherwise the one of z.
 *
 * Formula (4.2): Ch(x, y, z) = (x AND y) XOR (NOT x AND z).
 *
 * @param uint32_t x
 *   The word that chooses.
 * @param uint32_t y
 *   The word for its bits that are 1.
 * @param uint32_t z
 *   The word for its bits that are 0.
 *
 * @return uint32_t
 *   The chosen bits.
 */
static uint32_t choose(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (~x & z);
}

/**
 * Take the majority of three words, bit by bit.
 *
 * Formula (4.3): Maj(x, y, z) = (x AND y) XOR (x AND z) XOR (y AND z).
 *
 * @param uint32_t x
 *   The first word.
 * @param uint32_t y
 *   The second word.
 * @param uint32_t z
 *   The third word.
 *
 * @return uint32_t
 *   The bits that at least two of them have.
 */
static uint32_t majority(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}

/**
 * Mix the bits of a word for the second sum of a round.
 *
 * Formula (4.4): capital sigma 0 of x = ROTR 2 (x) XOR ROTR 13 (x) XOR ROTR 22 (x).
 *
 * @param uint32_t x
 *   The word.
 *
 * @return uint32_t
 *   The mixed word.
 */
static uint32_t big_sigma_0(uint32_t x) {
  uint32_t rotated_by_2 = rotate_right(x, 2);
  uint32_t rotated_by_13 = rotate_right(x, 13);
  uint32_t rotated_by_22 = rotate_right(x, 22);
  return rotated_by_2 ^ rotated_by_13 ^ rotated_by_22;
}

/**
 * Mix the bits of a word for the first sum of a round.
 *
 * Formula (4.5): capital sigma 1 of x = ROTR 6 (x) XOR ROTR 11 (x) XOR ROTR 25 (x).
 *
 * @param uint32_t x
 *   The word.
 *
 * @return uint32_t
 *   The mixed word.
 */
static uint32_t big_sigma_1(uint32_t x) {
  uint32_t rotated_by_6 = rotate_right(x, 6);
  uint32_t rotated_by_11 = rotate_right(x, 11);
  uint32_t rotated_by_25 = rotate_right(x, 25);
  return rotated_by_6 ^ rotated_by_11 ^ rotated_by_25;
}

/**
 * Mix the bits of the schedule's word that is 15 places back.
 *
 * Formula (4.6): small sigma 0 of x = ROTR 7 (x) XOR ROTR 18 (x) XOR SHR 3 (x).
 *
 * @param uint32_t x
 *   The word.
 *
 * @return uint32_t
 *   The mixed word.
 */
static uint32_t small_sigma_0(uint32_t x) {
  uint32_t rotated_by_7 = rotate_right(x, 7);
  uint32_t rotated_by_18 = rotate_right(x, 18);
  uint32_t shifted_by_3 = x >> 3;
  return rotated_by_7 ^ rotated_by_18 ^ shifted_by_3;
}

/**
 * Mix the bits of the schedule's word that is 2 places back.
 *
 * Formula (4.7): small sigma 1 of x = ROTR 17 (x) XOR ROTR 19 (x) XOR SHR 10 (x).
 *
 * @param uint32_t x
 *   The word.
 *
 * @return uint32_t
 *   The mixed word.
 */
static uint32_t small_sigma_1(uint32_t x) {
  uint32_t rotated_by_17 = rotate_right(x, 17);
  uint32_t rotated_by_19 = rotate_right(x, 19);
  uint32_t shifted_by_10 = x >> 10;
  return rotated_by_17 ^ rotated_by_19 ^ shifted_by_10;
}

/**
 * Fill the message schedule of a block, one word for each round (6.2.2, step 1).
 *
 * The first 16 words are the block itself. Every later one is
 * W[t] = small sigma 1 of W[t-2] + W[t-7] + small sigma 0 of W[t-15] + W[t-16].
 *
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The block.
 * @param uint32_t schedule_out[ROUND_COUNT]
 *   Receives the schedule, W.
 */
static void fill_message_schedule(const uint8_t block[SHA256_BLOCK_SIZE], uint32_t schedule_out[ROUND_COUNT]) {
  for (size_t t = 0; t < BLOCK_WORDS; t++) {
    schedule_out[t] = read_word(&block[t * sizeof(uint32_t)]);
  }
  for (size_t t = BLOCK_WORDS; t < ROUND_COUNT; t++) {
    uint32_t mixed_2_back = small_sigma_1(schedule_out[t - 2]);
    uint32_t mixed_15_back = small_sigma_0(schedule_out[t - 15]);
    schedule_out[t] = mixed_2_back + schedule_out[t - 7] + mixed_15_back + schedule_out[t - 16];
  }
}

/**
 * Run one round: calculate its two sums, the standard's T1 and T2, and move every variable
 * one place down (6.2.2, step 3).
 *
 * @param struct working_variables *variables
 *   The working variables.
 * @param uint32_t round_constant
 *   The constant of the round, K[t].
 * @param uint32_t word
 *   The word of the round, W[t].
 */
static void run_round(struct working_variables *variables, uint32_t round_constant, uint32_t word) {
  struct working_variables old = *variables;
  uint32_t mixed_e = big_sigma_1(old.e);
  uint32_t chosen = choose(old.e, old.f, old.g);
  uint32_t t1 = old.h + mixed_e + chosen + round_constant + word;
  uint32_t mixed_a = big_sigma_0(old.a);
  uint32_t common = majority(old.a, old.b, old.c);
  uint32_t t2 = mixed_a + common;
  variables->h = old.g;
  variables->g = old.f;
  variables->f = old.e;
  variables->e = old.d + t1;
  variables->d = old.c;
  variables->c = old.b;
  variables->b = old.a;
  variables->a = t1 + t2;
}

/**
 * Process one block of the message: change the hash value by it (6.2.2).
 *
 * @param struct sha256 *hasher
 *   The hasher, whose hash value changes.
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The block.
 */
static void sha256_process_block(struct sha256 *hasher, const uint8_t block[SHA256_BLOCK_SIZE]) {
  uint32_t schedule[ROUND_COUNT] = {0};
  fill_message_schedule(block, schedule);
  uint32_t *state = hasher->state;
  struct working_variables variables = {state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]};
  for (size_t t = 0; t < ROUND_COUNT; t++) {
    run_round(&variables, round_constants[t], schedule[t]);
  }
  state[0] += variables.a;
  state[1] += variables.b;
  state[2] += variables.c;
  state[3] += variables.d;
  state[4] += variables.e;
  state[5] += variables.f;
  state[6] += variables.g;
  state[7] += variables.h;
}

/**
 * Bring a hasher to the start of a message: the initial hash value (5.3.3), no bytes, and
 * no refusal.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void sha256_reset(struct sha256 *hasher) {
  memcpy(hasher->state, initial_hash_values, sizeof(hasher->state));
  hasher->block_length = 0;
  hasher->total_length = 0;
  hasher->is_incomplete = 0;
}

/** {@inheritdoc} */
struct sha256* sha256_create(void) {
  struct sha256 *hasher = allocator_allocate(1, sizeof(*hasher));
  if (hasher == NULL) {
    return NULL;
  }
  sha256_reset(hasher);
  return hasher;
}

/** {@inheritdoc} */
void sha256_destroy(struct sha256 *hasher) {
  allocator_free(hasher);
}

/**
 * Tell whether a hasher can take a piece of its message.
 *
 * @param const struct sha256 *hasher
 *   The hasher.
 * @param const uint8_t *data
 *   The bytes, or NULL.
 * @param size_t length
 *   Their number.
 *
 * @return int
 *   1 when it can, otherwise 0.
 */
static int sha256_piece_is_allowed(const struct sha256 *hasher, const uint8_t *data, size_t length) {
  if (hasher->is_incomplete != 0) {
    return 0;
  }
  if (data == NULL && length > 0) {
    return 0;
  }

  // A message has at most 2^64 - 1 bits (1). With more, their number wouldn't fit into the
  // last block, and the digest would be wrong.
  uint64_t largest_length = UINT64_MAX / 8;
  return length <= largest_length - hasher->total_length;
}

/**
 * Add bytes to the block that is being filled, as many as it has room for, and process it
 * when it is full.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const uint8_t *data
 *   The bytes.
 * @param size_t length
 *   Their number.
 *
 * @return size_t
 *   How many bytes it took.
 */
static size_t sha256_add_to_block(struct sha256 *hasher, const uint8_t *data, size_t length) {
  size_t room = SHA256_BLOCK_SIZE - hasher->block_length;
  size_t taken = smaller_size(room, length);
  memcpy(&hasher->block[hasher->block_length], data, taken);
  hasher->block_length += taken;
  if (hasher->block_length == SHA256_BLOCK_SIZE) {
    sha256_process_block(hasher, hasher->block);
    hasher->block_length = 0;
  }
  return taken;
}

/** {@inheritdoc} */
int sha256_update(struct sha256 *hasher, const uint8_t *data, size_t length) {
  if (hasher == NULL) {
    return 1;
  }
  if (!sha256_piece_is_allowed(hasher, data, length)) {
    hasher->is_incomplete = 1;
    return 1;
  }

  // Without bytes, data may be NULL, which memcpy() doesn't take.
  if (length == 0) {
    return 0;
  }
  hasher->total_length += length;
  size_t taken = sha256_add_to_block(hasher, data, length);

  // Whole blocks don't have to be copied.
  while (length - taken >= SHA256_BLOCK_SIZE) {
    sha256_process_block(hasher, &data[taken]);
    taken += SHA256_BLOCK_SIZE;
  }

  // Less than a block is left. When it is something, the hasher's block is empty and has
  // room for all of it.
  (void)sha256_add_to_block(hasher, &data[taken], length - taken);
  return 0;
}

/**
 * Fill the block with zeros up to a place.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param size_t end
 *   The first place that gets none; at least the number of bytes in the block.
 */
static void sha256_fill_with_zeros(struct sha256 *hasher, size_t end) {
  size_t zero_count = end - hasher->block_length;
  memset(&hasher->block[hasher->block_length], 0, zero_count);
  hasher->block_length = end;
}

/**
 * Pad the message: a bit of 1, and then zeros until only the length is missing in a block
 * (5.1.1).
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void sha256_pad(struct sha256 *hasher) {
  hasher->block[hasher->block_length] = 0x80;
  hasher->block_length++;

  // Without room for the length, the padding goes on in one more block.
  if (hasher->block_length > LENGTH_OFFSET) {
    sha256_fill_with_zeros(hasher, SHA256_BLOCK_SIZE);
    sha256_process_block(hasher, hasher->block);
    hasher->block_length = 0;
  }
  sha256_fill_with_zeros(hasher, LENGTH_OFFSET);
}

/**
 * Write the length of the message in bits into the last 8 bytes of the block (5.1.1).
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void sha256_write_bit_length(struct sha256 *hasher) {
  uint64_t bit_length = hasher->total_length * 8;
  uint32_t upper_word = (uint32_t)(bit_length >> 32);
  uint32_t lower_word = (uint32_t)bit_length;
  write_word(&hasher->block[LENGTH_OFFSET], upper_word);
  write_word(&hasher->block[LENGTH_OFFSET + sizeof(uint32_t)], lower_word);
}

/**
 * Write the hash value as the digest (6.2.2).
 *
 * @param const struct sha256 *hasher
 *   The hasher, after the last block.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the digest.
 */
static void sha256_write_digest(const struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  for (size_t i = 0; i < STATE_WORDS; i++) {
    write_word(&digest_out[i * sizeof(uint32_t)], hasher->state[i]);
  }
}

/** {@inheritdoc} */
int sha256_final(struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  if (hasher == NULL || digest_out == NULL) {
    return 1;
  }
  if (hasher->is_incomplete != 0) {
    sha256_reset(hasher);
    return 1;
  }
  sha256_pad(hasher);
  sha256_write_bit_length(hasher);
  sha256_process_block(hasher, hasher->block);
  sha256_write_digest(hasher, digest_out);
  sha256_reset(hasher);
  return 0;
}

/** {@inheritdoc} */
int sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE]) {
  if (digest == NULL || hex_out == NULL) {
    return 1;
  }

  // The text may be written over the digest, so the digest is read first.
  uint8_t bytes[SHA256_DIGEST_SIZE];
  memcpy(bytes, digest, sizeof(bytes));
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    unsigned upper_half = bytes[i] >> 4;
    unsigned lower_half = bytes[i] & 0x0F;
    hex_out[2 * i] = hex_digits[upper_half];
    hex_out[2 * i + 1] = hex_digits[lower_half];
  }
  hex_out[2 * SHA256_DIGEST_SIZE] = '\0';
  return 0;
}
