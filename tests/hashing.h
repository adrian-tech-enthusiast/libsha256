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
 * @file hashing.h
 * @brief What several tests do with a hasher.
 */

#ifndef HASHING_H
#define HASHING_H

#include <stddef.h>
#include <stdint.h>
#include "../include/sha256.h"

/**
 * Create a hasher that counts bytes which it never got, as if they had left its hash value as it
 * was. So a test can have a message that is too long to be fed.
 *
 * @param uint64_t length
 *   The number of these bytes.
 *
 * @return struct sha256*
 *   The hasher, which sha256_destroy() frees. NULL when the memory is missing. No test asks for
 *   it: each function of the library refuses to work without a hasher, so the check fails.
 */
struct sha256* create_hasher_behind(uint64_t length);

/**
 * Give a whole message to a hasher, and finish it.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const void *message
 *   The message.
 * @param size_t length
 *   Its number of bytes.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the digest.
 *
 * @return enum sha256_status
 *   SHA256_OK, or the answer of the first call that failed.
 */
enum sha256_status hash_at_once(struct sha256 *hasher, const void *message, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE]);

/**
 * Give a message to a hasher in pieces of one size, and finish it.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const uint8_t *message
 *   The message.
 * @param size_t length
 *   Its number of bytes.
 * @param size_t piece_size
 *   The size of the pieces; the last one may be smaller.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the digest as a text.
 *
 * @return enum sha256_status
 *   SHA256_OK, or the answer of the first call that failed.
 */
enum sha256_status hash_in_pieces(struct sha256 *hasher, const uint8_t *message, size_t length, size_t piece_size, char hex_out[SHA256_HEX_SIZE]);

#endif // HASHING_H
