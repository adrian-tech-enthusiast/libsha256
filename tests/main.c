/**
 * @file main.c
 * @brief The unit tests of libsha256.
 */

#include <stddef.h>
#include <stdlib.h>
#include <allocator_counter.h>
#include <test.h>
#include "allocation_unit_tests.h"
#include "digest_unit_tests.h"
#include "hex_unit_tests.h"
#include "refusal_unit_tests.h"
#include "stream_unit_tests.h"

/**
 * Run every group. A group that leaves a block of memory fails.
 *
 * @return int
 *   EXIT_SUCCESS when every check passed, otherwise EXIT_FAILURE.
 */
int main(void) {
  struct allocator_counter *counter = allocator_counter_of_program();
  if (allocator_counter_install(counter) != 0) {
    // The program ends with a failure anyway.
    (void)unit_test_report("the counter", 0, "it stands before malloc()");
    return EXIT_FAILURE;
  }
  static const struct unit_test_group groups[] = {
    {"the digests", run_digest_unit_tests},
    {"the digest of a stream", run_stream_unit_tests},
    {"the text of a digest", run_hex_unit_tests},
    {"the refusals", run_refusal_unit_tests},
    {"missing memory", run_allocation_unit_tests},
  };
  size_t group_count = sizeof(groups) / sizeof(groups[0]);
  return unit_test_run_groups(groups, group_count, allocator_counter_blocks_of_context, counter);
}
