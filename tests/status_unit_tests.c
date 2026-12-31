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
 * @file status_unit_tests.c
 * @brief The unit tests of the sentences for the statuses.
 */

#include <stddef.h>
#include <stdlib.h>
#include <test.h>
#include "../include/sha256.h"
#include "status_unit_tests.h"

/**
 * A status and its sentence.
 */
struct status_case {

  /**
   * What it is, for the line of the check.
   *
   * @var const char *name.
   */
  const char *name;

  /**
   * The status.
   *
   * @var enum sha256_status status.
   */
  enum sha256_status status;

  /**
   * Its sentence.
   *
   * @var const char *expected.
   */
  const char *expected;
};

/**
 * Every status, and the numbers right before and behind them, which are none.
 */
static const struct status_case status_cases[] = {
  {"the sentence for SHA256_OK", SHA256_OK, "It worked."},
  {"the sentence for SHA256_BAD_ARGUMENT", SHA256_BAD_ARGUMENT, "The call is wrong: something that it needs is NULL."},
  {"the sentence for SHA256_TOO_LARGE", SHA256_TOO_LARGE, "The message has more than 2^61 - 1 bytes."},
  {"the sentence for SHA256_WRONG_FORM", SHA256_WRONG_FORM, "The text is not a digest of 64 digits in lowercase."},
  {"the sentence for SHA256_READ_FAILED", SHA256_READ_FAILED, "The stream could not be read to its end."},
  {"the sentence for the number behind them", (enum sha256_status)(SHA256_READ_FAILED + 1), "This number is no status of libsha256."},
  {"the sentence for the number before them", (enum sha256_status)-1, "This number is no status of libsha256."},
};

/** {@inheritdoc} */
int run_status_unit_tests(void) {
  int failures = 0;
  for (size_t i = 0; i < sizeof(status_cases) / sizeof(status_cases[0]); i++) {
    const char *text = sha256_status_text(status_cases[i].status);
    failures += unit_test_text(status_cases[i].name, text, status_cases[i].expected);
  }
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
