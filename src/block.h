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
 * @file block.h
 * @brief What one block of the message does to the hash value.
 */

#ifndef BLOCK_H
#define BLOCK_H

#include <stdint.h>
#include "../include/sha256.h"

/**
 * The number of words in the hash value (FIPS 180-4, 5.3.3).
 */
#define HASH_WORDS 8

/**
 * Process one block of the message: change the hash value by it (6.2.2).
 *
 * @param uint32_t hash_value[HASH_WORDS]
 *   The hash value after the block before, which the standard calls H.
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The block.
 */
void sha256_internal_process_block(uint32_t hash_value[HASH_WORDS], const uint8_t block[SHA256_BLOCK_SIZE]);

#endif // BLOCK_H
