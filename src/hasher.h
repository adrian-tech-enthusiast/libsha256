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
   * SHA256_OK, or why a piece of the message was refused.
   *
   * @var enum sha256_status status.
   */
  enum sha256_status status;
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
 * @param int *system_error_out
 *   Receives the system's number for the reason when a read fails.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_TOO_LARGE or SHA256_READ_FAILED.
 */
enum sha256_status sha256_internal_take_stream(struct sha256 *hasher, FILE *stream, int *system_error_out);

#endif // HASHER_H
