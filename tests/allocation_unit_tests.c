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
 * The most rounds of the job below, which is more than its requests.
 */
#define MOST_ROUNDS 10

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
  char text[ALLOCATOR_COUNTER_TEXT_SIZE];
  struct allocator_counter_report report = allocator_counter_fail_each(counter, hash_twice, NULL, MOST_ROUNDS);
  int is_right = allocator_counter_describe(&report, 1, text, sizeof(text));
  int failures = unit_test_report("a hasher and two messages", is_right, text);

  // The same, but no request after the failing one is granted.
  report = allocator_counter_fail_from_each(counter, hash_twice, NULL, MOST_ROUNDS);
  is_right = allocator_counter_describe(&report, 1, text, sizeof(text));
  failures += unit_test_report("a hasher and two messages, with no memory after that", is_right, text);
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
