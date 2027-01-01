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
 * @file block.c
 * @brief The arithmetic of SHA-256: change the hash value by one block, in 64 rounds.
 *
 * It follows section 6.2.2 of FIPS 180-4. The functions have the names of the standard, and
 * the numbers in their comments are those of its sections and formulas. The words are put
 * together byte by byte, so the result doesn't depend on the byte order of the machine.
 * num_rotate_right32() is the ROTR of the standard (3.2).
 */

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <num.h>
#include "block.h"

/**
 * What this file assumes about the machine. A compiler that has it otherwise
 * stops here with the message.
 */
_Static_assert(CHAR_BIT == 8, "libsha256 needs bytes of 8 bits: a block is 64 of them, and a digest 32");

/**
 * The number of words in a block (5.2.1).
 */
#define BLOCK_WORDS 16

/**
 * The number of rounds that a block goes through. Each one has a word of the message schedule,
 * W[0..63] (6.2.2).
 */
#define ROUND_COUNT 64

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
 * The working variables of the rounds, which the standard calls a to h (6.2.2). They start
 * as the eight words of the hash value, and each round moves them one place down.
 */
struct working_variables {

  /**
   * The sum T1 + T2 of the last round.
   *
   * @var uint32_t a.
   */
  uint32_t a;

  /**
   * What a was one round ago.
   *
   * @var uint32_t b.
   */
  uint32_t b;

  /**
   * What a was two rounds ago.
   *
   * @var uint32_t c.
   */
  uint32_t c;

  /**
   * What a was three rounds ago.
   *
   * @var uint32_t d.
   */
  uint32_t d;

  /**
   * What d was one round ago, plus T1 of the last round.
   *
   * @var uint32_t e.
   */
  uint32_t e;

  /**
   * What e was one round ago.
   *
   * @var uint32_t f.
   */
  uint32_t f;

  /**
   * What e was two rounds ago.
   *
   * @var uint32_t g.
   */
  uint32_t g;

  /**
   * What e was three rounds ago.
   *
   * @var uint32_t h.
   */
  uint32_t h;
};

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
  uint32_t rotated_by_2 = num_rotate_right32(x, 2);
  uint32_t rotated_by_13 = num_rotate_right32(x, 13);
  uint32_t rotated_by_22 = num_rotate_right32(x, 22);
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
  uint32_t rotated_by_6 = num_rotate_right32(x, 6);
  uint32_t rotated_by_11 = num_rotate_right32(x, 11);
  uint32_t rotated_by_25 = num_rotate_right32(x, 25);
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
  uint32_t rotated_by_7 = num_rotate_right32(x, 7);
  uint32_t rotated_by_18 = num_rotate_right32(x, 18);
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
  uint32_t rotated_by_17 = num_rotate_right32(x, 17);
  uint32_t rotated_by_19 = num_rotate_right32(x, 19);
  uint32_t shifted_by_10 = x >> 10;
  return rotated_by_17 ^ rotated_by_19 ^ shifted_by_10;
}

/**
 * Fill the message schedule of a block, one word for each round (6.2.2, step 1).
 *
 * W is the schedule, and t the number of a round, from 0. The first 16 words are the block
 * itself. Every later one is
 * W[t] = small sigma 1 of W[t-2] + W[t-7] + small sigma 0 of W[t-15] + W[t-16].
 *
 * @param const uint8_t block[SHA256_BLOCK_SIZE]
 *   The block.
 * @param uint32_t schedule_out[ROUND_COUNT]
 *   Receives the schedule.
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
 * Run one round: calculate its two sums, and move every variable one place down (6.2.2,
 * step 3). The standard calls the sums T1 and T2, and has no other names for them.
 *
 * @param struct working_variables *variables
 *   The working variables.
 * @param uint32_t round_constant
 *   The constant of the round, which the standard calls K[t].
 * @param uint32_t word
 *   The word of the round in the message schedule, W[t].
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
 * Start the working variables with the hash value (6.2.2, step 2).
 *
 * @param const uint32_t hash_value[SHA256_WORD_COUNT]
 *   The hash value of the blocks before.
 *
 * @return struct working_variables
 *   The variables for the first round.
 */
static struct working_variables start_variables(const uint32_t hash_value[SHA256_WORD_COUNT]) {
  struct working_variables variables = {
    .a = hash_value[0],
    .b = hash_value[1],
    .c = hash_value[2],
    .d = hash_value[3],
    .e = hash_value[4],
    .f = hash_value[5],
    .g = hash_value[6],
    .h = hash_value[7],
  };
  return variables;
}

/**
 * Add the working variables to the hash value, after the last round (6.2.2, step 4).
 *
 * @param uint32_t hash_value[SHA256_WORD_COUNT]
 *   The hash value of the blocks before. It becomes the one with this block.
 * @param const struct working_variables *variables
 *   The variables after the last round.
 */
static void add_variables(uint32_t hash_value[SHA256_WORD_COUNT], const struct working_variables *variables) {
  hash_value[0] += variables->a;
  hash_value[1] += variables->b;
  hash_value[2] += variables->c;
  hash_value[3] += variables->d;
  hash_value[4] += variables->e;
  hash_value[5] += variables->f;
  hash_value[6] += variables->g;
  hash_value[7] += variables->h;
}

/** {@inheritdoc} */
void sha256_internal_process_block(uint32_t hash_value[SHA256_WORD_COUNT], const uint8_t block[SHA256_BLOCK_SIZE]) {
  uint32_t schedule[ROUND_COUNT];
  fill_message_schedule(block, schedule);
  struct working_variables variables = start_variables(hash_value);
  for (size_t t = 0; t < ROUND_COUNT; t++) {
    run_round(&variables, round_constants[t], schedule[t]);
  }
  add_variables(hash_value, &variables);
}
