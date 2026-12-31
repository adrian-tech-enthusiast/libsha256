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
 * @file allocation_unit_tests.c
 * @brief The unit tests of what happens when the memory is missing.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <allocator_counter.h>
#include <test.h>
#include "../include/sha256.h"
#include "allocation_unit_tests.h"
#include "hashing.h"

/**
 * Hash two messages with one hasher.
 *
 * @param void *context
 *   Nothing.
 *
 * @return enum allocator_job_result
 *   How the job ended.
 */
static enum allocator_job_result hash_twice(void *context) {
  (void)context;
  struct sha256 *hasher = sha256_create();
  if (hasher == NULL) {
    return ALLOCATOR_JOB_FAILED;
  }
  const uint8_t message[] = {'a', 'b', 'c'};
  uint8_t digest[SHA256_DIGEST_SIZE];
  enum sha256_status first_status = hash_at_once(hasher, message, sizeof(message), digest);
  enum sha256_status second_status = hash_at_once(hasher, message, sizeof(message), digest);
  sha256_destroy(hasher);
  return (first_status == SHA256_OK && second_status == SHA256_OK) ? ALLOCATOR_JOB_DONE : ALLOCATOR_JOB_WRONG;
}

/**
 * Check that sha256_hash() and sha256_hash_hex() ask for no memory.
 *
 * @param const struct allocator_counter *counter
 *   The counter of the program.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_no_request(const struct allocator_counter *counter) {
  const uint8_t message[] = {'a', 'b', 'c'};
  uint8_t digest[SHA256_DIGEST_SIZE];
  size_t earlier_count = allocator_counter_calls(counter);
  enum sha256_status status = sha256_hash(message, sizeof(message), digest);
  char hex[SHA256_HEX_SIZE];
  enum sha256_status text_status = sha256_hash_hex(message, sizeof(message), hex);
  size_t later_count = allocator_counter_calls(counter);
  return unit_test_report("sha256_hash() and sha256_hash_hex()", status == SHA256_OK && text_status == SHA256_OK && later_count == earlier_count, "they ask for no memory");
}

/**
 * Check that sha256_hash_stream() and sha256_hash_stream_hex() ask for no memory.
 *
 * @param const struct allocator_counter *counter
 *   The counter of the program.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_no_request_for_stream(const struct allocator_counter *counter) {
  FILE *stream = fopen("/dev/null", "rb");
  if (stream == NULL) {
    return unit_test_report("sha256_hash_stream()", 0, "the test's own stream");
  }
  uint8_t digest[SHA256_DIGEST_SIZE];
  size_t earlier_count = allocator_counter_calls(counter);
  enum sha256_status status = sha256_hash_stream(stream, digest, NULL);
  char hex[SHA256_HEX_SIZE];
  enum sha256_status text_status = sha256_hash_stream_hex(stream, hex, NULL);
  size_t later_count = allocator_counter_calls(counter);
  (void)fclose(stream); // It was only read.
  return unit_test_report("sha256_hash_stream() and sha256_hash_stream_hex()", status == SHA256_OK && text_status == SHA256_OK && later_count == earlier_count, "they ask for no memory");
}

/** {@inheritdoc} */
int run_allocation_unit_tests(void) {
  struct allocator_counter *counter = allocator_counter_of_program();
  const struct allocator_counter_job counted_job = {.run = hash_twice, .request_count = 1};
  char text[ALLOCATOR_COUNTER_TEXT_SIZE];
  bool is_right = (allocator_counter_fail_both_ways(counter, &counted_job, text, sizeof(text)) != 0);
  int failures = unit_test_report("a hasher and two messages", is_right, text);
  failures += check_no_request(counter);
  failures += check_no_request_for_stream(counter);
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
