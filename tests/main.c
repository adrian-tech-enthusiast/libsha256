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
 * @file main.c
 * @brief The unit tests of libsha256.
 */

#include <stddef.h>
#include <test.h>
#include "digest_unit_tests.h"
#include "hex_unit_tests.h"
#include "refusal_unit_tests.h"
#include "status_unit_tests.h"
#include "stream_unit_tests.h"

/**
 * Run every group.
 *
 * @return int
 *   EXIT_SUCCESS when every check passed, otherwise EXIT_FAILURE.
 */
int main(void) {
  static const struct unit_test_group groups[] = {
    {"the digests", run_digest_unit_tests, NULL},
    {"the digest of a stream", run_stream_unit_tests, NULL},
    {"the text of a digest", run_hex_unit_tests, NULL},
    {"the refusals", run_refusal_unit_tests, NULL},
    {"the sentences for the statuses", run_status_unit_tests, NULL},
  };
  size_t group_count = sizeof(groups) / sizeof(groups[0]);
  return unit_test_run_groups(groups, group_count);
}
