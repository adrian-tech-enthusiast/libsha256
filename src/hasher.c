/**
 * @file hasher.c
 * @brief Take a message in pieces, cut it into blocks, pad the last one, and give the digest.
 *
 * The numbers in the comments are the sections of FIPS 180-4.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <allocator.h>
#include "hasher.h"

/**
 * What this file assumes about the machine. A compiler that has it otherwise
 * stops here with the message.
 */
_Static_assert(SIZE_MAX <= UINT64_MAX, "libsha256 needs a size_t of at most 64 bits: the length of a message is counted in an uint64_t");

/**
 * Where the length of the message stands in the last block: in its last 8 bytes (5.1.1).
 */
#define LENGTH_OFFSET (SHA256_BLOCK_SIZE - 8)

/**
 * The eight initial hash values (FIPS 180-4, 5.3.3): the first 32 bits of
 * the fractional parts of the square roots of the first eight primes
 * (2, 3, 5, 7, 11, 13, 17, 19).
 */
static const uint32_t initial_hash_values[HASH_WORDS] = {
  UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85), UINT32_C(0x3c6ef372),
  UINT32_C(0xa54ff53a), UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
  UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19),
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
 * Bring a hasher to the start of a message: the initial hash value (5.3.3), no bytes, and
 * no refusal.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void sha256_reset(struct sha256 *hasher) {
  memcpy(hasher->hash_value, initial_hash_values, sizeof(hasher->hash_value));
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
    sha256_internal_process_block(hasher->hash_value, hasher->block);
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
    sha256_internal_process_block(hasher->hash_value, &data[taken]);
    taken += SHA256_BLOCK_SIZE;
  }

  // Less than a block is left. When it is something, the hasher's block is empty and has
  // room for all of it.
  (void)sha256_add_to_block(hasher, &data[taken], length - taken);
  return 0;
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
    sha256_internal_process_block(hasher->hash_value, hasher->block);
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
  for (size_t i = 0; i < HASH_WORDS; i++) {
    write_word(&digest_out[i * sizeof(uint32_t)], hasher->hash_value[i]);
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
  sha256_internal_process_block(hasher->hash_value, hasher->block);
  sha256_write_digest(hasher, digest_out);
  sha256_reset(hasher);
  return 0;
}
