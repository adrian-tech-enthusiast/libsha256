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
