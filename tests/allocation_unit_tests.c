/**
 * @file allocation_unit_tests.c
 * @brief The unit tests of what happens when the memory is missing.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <test.h>
#include "../include/sha256.h"
#include "allocation_unit_tests.h"

/**
 * Room for the name of a check: its text, and two numbers of up to 20 digits.
 */
#define NAME_SIZE 96

/** {@inheritdoc} */
int run_allocation_unit_tests(struct allocator_counter *counter) {
  int failures = 0;

  // With enough memory: one call and one block, which goes back.
  const size_t earlier_call_count = allocator_counter_calls(counter);
  struct sha256 *hasher = sha256_create();
  const size_t call_count = allocator_counter_calls(counter) - earlier_call_count;
  const size_t block_count = allocator_counter_blocks(counter);
  sha256_destroy(hasher);
  const size_t left_count = allocator_counter_blocks(counter);
  char name[NAME_SIZE];
  snprintf(name, sizeof(name), "it takes 1 call and 1 block (%zu and %zu)", call_count, block_count);
  failures += unit_test_report("sha256_create()", (call_count == 1) && (block_count == 1), name);
  failures += unit_test_report("sha256_destroy()", left_count == 0, "it gives the block back");

  // Without memory there is no hasher, and destroying nothing does nothing.
  allocator_counter_fail_once(counter, 1);
  hasher = sha256_create();
  allocator_counter_fail_none(counter);
  failures += unit_test_report("sha256_create()", hasher == NULL, "it gives NULL without memory");
  sha256_destroy(hasher);
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
