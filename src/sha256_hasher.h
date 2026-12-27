/**
 * @file sha256_hasher.h
 * @brief What a hasher holds.
 *
 * Only the library's own files use it, and the tests that need a message which is too long
 * to be fed: they set its length by hand.
 */

#ifndef SHA256_HASHER_H
#define SHA256_HASHER_H

#include <stddef.h>
#include <stdint.h>
#include "../include/sha256.h"

/**
 * The number of words in the hash value (FIPS 180-4, 5.3.3).
 */
#define STATE_WORDS 8

/**
 * A hasher in the middle of a message.
 */
struct sha256 {

  /**
   * The hash value after the last full block, the standard's H.
   *
   * @var uint32_t state[STATE_WORDS].
   */
  uint32_t state[STATE_WORDS];

  /**
   * The bytes that don't fill a block yet.
   *
   * @var uint8_t block[SHA256_BLOCK_SIZE].
   */
  uint8_t block[SHA256_BLOCK_SIZE];

  /**
   * The number of these bytes, below SHA256_BLOCK_SIZE between two calls.
   *
   * @var size_t block_length.
   */
  size_t block_length;

  /**
   * The number of bytes of the message so far.
   *
   * @var uint64_t total_length.
   */
  uint64_t total_length;

  /**
   * 1 when a piece of the message was refused, otherwise 0.
   *
   * @var int is_incomplete.
   */
  int is_incomplete;
};

#endif // SHA256_HASHER_H
