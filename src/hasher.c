/*
  +----------------------------------------------------------------------+
  | Copyright 2026 Adrián Morelos                                        |
  +----------------------------------------------------------------------+
  | This source file is subject to the Apache License 2.0 that is        |
  | bundled with this package in the file LICENSE, and is available      |
  | through the World Wide Web at                                        |
  | <https://www.apache.org/licenses/LICENSE-2.0>.                       |
  |                                                                      |
  | SPDX-License-Identifier: Apache-2.0                                  |
  +----------------------------------------------------------------------+
  | Author: Adrián Morelos <https://github.com/adrian-tech-enthusiast>   |
  +----------------------------------------------------------------------+
*/

/**
 * @file hasher.c
 * @brief Take a message in pieces, cut it into blocks, pad the last one, and give the digest.
 *
 * The numbers in the comments are the sections of FIPS 180-4.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <allocator.h>
#include <num.h>
#include "hasher.h"

/**
 * What this file assumes about the machine. A compiler that has it otherwise
 * stops here with the message.
 */
_Static_assert(SIZE_MAX <= UINT64_MAX, "libsha256 needs a size_t of at most 64 bits: the length of a message is counted in a uint64_t");

/**
 * Where the length of the message stands in the last block: in its last 8 bytes (5.1.1).
 */
#define LENGTH_OFFSET (SHA256_BLOCK_SIZE - 8)

/**
 * How many bytes of a stream are read at once.
 */
#define STREAM_PIECE_SIZE 4096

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
 * Bring a hasher to the start of a message: the initial hash value (5.3.3), no bytes, and
 * no refusal.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void reset_hasher(struct sha256 *hasher) {
  memcpy(hasher->hash_value, initial_hash_values, sizeof(hasher->hash_value));
  hasher->block_length = 0;
  hasher->total_length = 0;
  hasher->status = SHA256_OK;
}

/** {@inheritdoc} */
struct sha256* sha256_create(void) {
  struct sha256 *hasher = allocator_allocate(1, sizeof(*hasher));
  if (hasher == NULL) {
    return NULL;
  }
  reset_hasher(hasher);
  return hasher;
}

/** {@inheritdoc} */
void sha256_destroy(struct sha256 *hasher) {
  allocator_free(hasher);
}

/**
 * Say whether a hasher can take a piece of its message.
 *
 * @param const struct sha256 *hasher
 *   The hasher.
 * @param const void *data
 *   The bytes, or NULL.
 * @param size_t length
 *   How many there are.
 *
 * @return enum sha256_status
 *   SHA256_OK, or why the piece is refused. After a refused piece, it is the answer for that one.
 */
static enum sha256_status check_piece(const struct sha256 *hasher, const void *data, size_t length) {
  if (hasher->status != SHA256_OK) {
    return hasher->status;
  }
  if (data == NULL && length > 0) {
    return SHA256_BAD_ARGUMENT;
  }

  // A message has at most 2^64 - 1 bits (1). With more, their number wouldn't fit into the
  // last block, and the digest would be wrong.
  uint64_t largest_length = UINT64_MAX / 8;
  return (length <= largest_length - hasher->total_length) ? SHA256_OK : SHA256_TOO_LARGE;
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
static size_t add_to_block(struct sha256 *hasher, const uint8_t *data, size_t length) {
  size_t room = SHA256_BLOCK_SIZE - hasher->block_length;
  size_t taken = num_smaller_size(room, length);
  memcpy(&hasher->block[hasher->block_length], data, taken);
  hasher->block_length += taken;
  if (hasher->block_length == SHA256_BLOCK_SIZE) {
    sha256_internal_process_block(hasher->hash_value, hasher->block);
    hasher->block_length = 0;
  }
  return taken;
}

/**
 * Take the bytes of a piece: fill the block that is begun, hash the whole blocks where they are,
 * and keep the rest.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const uint8_t *data
 *   The bytes.
 * @param size_t length
 *   Their number.
 */
static void take_bytes(struct sha256 *hasher, const uint8_t *data, size_t length) {
  size_t taken = 0;
  if (hasher->block_length > 0) {
    taken = add_to_block(hasher, data, length);
  }

  // Whole blocks don't have to be copied.
  while (length - taken >= SHA256_BLOCK_SIZE) {
    sha256_internal_process_block(hasher->hash_value, &data[taken]);
    taken += SHA256_BLOCK_SIZE;
  }

  // Less than a block is left. When it is something, the hasher's block is empty and has
  // room for all of it.
  (void)add_to_block(hasher, &data[taken], length - taken);
}

/** {@inheritdoc} */
enum sha256_status sha256_update(struct sha256 *hasher, const void *data, size_t length) {
  if (hasher == NULL) {
    return SHA256_BAD_ARGUMENT;
  }
  hasher->status = check_piece(hasher, data, length);

  // Without bytes, data may be NULL, which memcpy() doesn't take.
  if (hasher->status != SHA256_OK || length == 0) {
    return hasher->status;
  }
  hasher->total_length += length;
  take_bytes(hasher, data, length);
  return SHA256_OK;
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
static void fill_with_zeros(struct sha256 *hasher, size_t end) {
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
static void pad_message(struct sha256 *hasher) {
  hasher->block[hasher->block_length] = 0x80;
  hasher->block_length++;

  // Without room for the length, the padding goes on in one more block.
  if (hasher->block_length > LENGTH_OFFSET) {
    fill_with_zeros(hasher, SHA256_BLOCK_SIZE);
    sha256_internal_process_block(hasher->hash_value, hasher->block);
    hasher->block_length = 0;
  }
  fill_with_zeros(hasher, LENGTH_OFFSET);
}

/**
 * Write the length of the message in bits into the last 8 bytes of the block (5.1.1).
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
static void write_bit_length(struct sha256 *hasher) {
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
static void write_digest(const struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  for (size_t i = 0; i < HASH_WORDS; i++) {
    write_word(&digest_out[i * sizeof(uint32_t)], hasher->hash_value[i]);
  }
}

/** {@inheritdoc} */
enum sha256_status sha256_final(struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  if (hasher == NULL || digest_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }
  enum sha256_status status = hasher->status;
  if (status == SHA256_OK) {
    pad_message(hasher);
    write_bit_length(hasher);
    sha256_internal_process_block(hasher->hash_value, hasher->block);
    write_digest(hasher, digest_out);
  }
  reset_hasher(hasher);
  return status;
}

/** {@inheritdoc} */
enum sha256_status sha256_hash(const void *data, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  struct sha256 hasher;
  reset_hasher(&hasher);
  (void)sha256_update(&hasher, data, length); // sha256_final() has the same answer.
  return sha256_final(&hasher, digest_out);
}

/** {@inheritdoc} */
enum sha256_status sha256_internal_take_stream(struct sha256 *hasher, FILE *stream, int *system_error_out) {
  uint8_t piece[STREAM_PIECE_SIZE];
  size_t length = sizeof(piece);
  enum sha256_status status = SHA256_OK;

  // A piece that isn't full is the last one: the stream has ended, or the read has failed.
  while (status == SHA256_OK && length == sizeof(piece)) {
    length = fread(piece, 1, sizeof(piece), stream);
    if (ferror(stream) != 0) {
      *system_error_out = errno;
      return SHA256_READ_FAILED;
    }
    status = sha256_update(hasher, piece, length);
  }
  return status;
}

/** {@inheritdoc} */
enum sha256_status sha256_hash_stream(FILE *stream, uint8_t digest_out[SHA256_DIGEST_SIZE], int *system_error_out) {
  int unused_error = 0;
  int *system_error = (system_error_out != NULL) ? system_error_out : &unused_error;
  *system_error = 0;
  if (stream == NULL || digest_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }
  if (ferror(stream) != 0) {
    *system_error = EIO;
    return SHA256_READ_FAILED;
  }
  struct sha256 hasher;
  reset_hasher(&hasher);
  enum sha256_status status = sha256_internal_take_stream(&hasher, stream, system_error);
  return (status == SHA256_OK) ? sha256_final(&hasher, digest_out) : status;
}
