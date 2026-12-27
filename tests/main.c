/**
 * @file main.c
 * @brief The unit tests of libsha256.
 */

#include <stddef.h>
#include <stdlib.h>
#include <test.h>
#include "allocation_unit_tests.h"
#include "digest_unit_tests.h"
#include "hex_unit_tests.h"
#include "refusal_unit_tests.h"
#include "test_memory.h"

/**
 * Run every group. A group that leaves a block of memory fails.
 *
 * @return int
 *   EXIT_SUCCESS when every check passed, otherwise EXIT_FAILURE.
 */
int main(void) {
  if (test_memory_start() != 0) {
    (void)unit_test_report("the counter", 0, "it stands before malloc()");
    return EXIT_FAILURE;
  }
  static const struct unit_test_group groups[] = {
    {"the digests", run_digest_unit_tests},
    {"the text of a digest", run_hex_unit_tests},
    {"the refusals", run_refusal_unit_tests},
    {"missing memory", run_allocation_unit_tests},
  };
  size_t group_count = sizeof(groups) / sizeof(groups[0]);
  const struct allocator_counter *counter = test_memory_counter();
  return unit_test_run_groups(groups, group_count, test_memory_blocks, counter);
}
