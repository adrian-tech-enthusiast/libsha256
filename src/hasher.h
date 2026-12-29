/**
 * @file hasher.h
 * @brief What a hasher holds.
 *
 * Only the library's own files use it, and the tests that need a message which is too long
 * to be fed: they set its length by hand.
 */

#ifndef HASHER_H
#define HASHER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../include/sha256.h"
#include "block.h"

/**
 * A hasher in the middle of a message.
 */
struct sha256 {

  /**
   * The hash value after the last full block, which the standard calls H (6.2.2).
   *
   * @var uint32_t hash_value[HASH_WORDS].
   */
  uint32_t hash_value[HASH_WORDS];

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
   * @var int has_refused_piece.
   */
  int has_refused_piece;
};

/**
 * Give a hasher the bytes from where a stream stands to its end.
 *
 * It is here for a test, which can't make a stream that is too long.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param FILE *stream
 *   The stream.
 *
 * @return int
 *   0 on success; otherwise 1 with the reason in errno, as sha256_hash_stream() says it.
 */
int sha256_internal_take_stream(struct sha256 *hasher, FILE *stream);

#endif // HASHER_H
