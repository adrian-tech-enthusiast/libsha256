/**
 * @file allocation_unit_tests.h
 * @brief The unit tests of what happens when the memory is missing.
 */

#ifndef ALLOCATION_UNIT_TESTS_H
#define ALLOCATION_UNIT_TESTS_H

#include <allocator_counter.h>

/**
 * Creates and frees a hasher, and lets its one allocation fail.
 *
 * @param struct allocator_counter *counter
 *   The counter that the program has set as its allocator. It has no block now.
 *
 * @return int
 *   EXIT_SUCCESS when every test passed, otherwise EXIT_FAILURE.
 */
int run_allocation_unit_tests(struct allocator_counter *counter);

#endif // ALLOCATION_UNIT_TESTS_H
