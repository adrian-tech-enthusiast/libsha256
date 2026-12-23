#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include "../include/sha256.h"
#include "allocation_unit_tests.h"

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
  if (call_count == 1 && block_count == 1 && left_count == 0) {
    printf("PASS: a hasher is one block, and it goes back\n");
  } else {
    printf("FAIL: a hasher took %zu calls and %zu blocks, and %zu blocks are left\n", call_count, block_count, left_count);
    failures++;
  }

  // Without memory there is no hasher, and destroying nothing does nothing.
  allocator_counter_fail_once(counter, 1);
  hasher = sha256_create();
  allocator_counter_fail_none(counter);
  if (hasher == NULL) {
    printf("PASS: sha256_create() gives NULL without memory\n");
  } else {
    printf("FAIL: sha256_create() gave a hasher without memory\n");
    failures++;
  }
  sha256_destroy(hasher);
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
