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
 * @file hashing.c
 * @brief What several tests do with a hasher.
 */

#include <stddef.h>
#include <stdint.h>
#include <num.h>
#include "../src/hasher.h"
#include "hashing.h"

/** {@inheritdoc} */
struct sha256 start_hasher_behind(uint64_t length) {
  struct sha256 hasher = sha256_start();
  sha256_internal_begin_message(&hasher);
  hasher.total_length = length;
  return hasher;
}

/** {@inheritdoc} */
enum sha256_status hash_at_once(struct sha256 *hasher, const void *message, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE]) {
  enum sha256_status status = sha256_update(hasher, message, length);
  return (status == SHA256_OK) ? sha256_final(hasher, digest_out) : status;
}

/** {@inheritdoc} */
enum sha256_status hash_in_pieces(struct sha256 *hasher, const uint8_t *message, size_t length, size_t piece_size, char hex_out[SHA256_HEX_SIZE]) {
  for (size_t place = 0; place < length; place += piece_size) {
    size_t left_count = length - place;
    size_t size = num_smaller_size(left_count, piece_size);
    enum sha256_status status = sha256_update(hasher, message + place, size);
    if (status != SHA256_OK) {
      return status;
    }
  }
  uint8_t digest[SHA256_DIGEST_SIZE] = {0};
  enum sha256_status final_status = sha256_final(hasher, digest);
  return (final_status == SHA256_OK) ? sha256_to_hex(digest, hex_out) : final_status;
}
