/**
 * @file allocation_unit_tests.c
 * @brief The unit tests of what happens when the memory is missing.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <allocator_counter.h>
#include <test.h>
#include "../include/sha256.h"
#include "allocation_unit_tests.h"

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
  int status = sha256_update(hasher, message, sizeof(message));
  status += sha256_final(hasher, digest);
  status += sha256_update(hasher, message, sizeof(message));
  status += sha256_final(hasher, digest);
  sha256_destroy(hasher);
  return (status == 0) ? ALLOCATOR_JOB_DONE : ALLOCATOR_JOB_WRONG;
}

/** {@inheritdoc} */
int run_allocation_unit_tests(void) {
  struct allocator_counter *counter = allocator_counter_of_program();
  const struct allocator_counter_job counted_job = {.run = hash_twice, .request_count = 1};
  char text[ALLOCATOR_COUNTER_TEXT_SIZE];
  int is_right = allocator_counter_fail_both_ways(counter, &counted_job, text, sizeof(text));
  int failures = unit_test_report("a hasher and two messages", is_right, text);
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
