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
 * @file status_codes.c
 * @brief The sentence for each status.
 */

#include "../include/sha256_status_codes.h"

/** {@inheritdoc} */
const char* sha256_status_text(enum sha256_status status) {
  switch (status) {
    case SHA256_OK:
      return "It worked.";
    case SHA256_BAD_ARGUMENT:
      return "The call is wrong: something that it needs is NULL.";
    case SHA256_TOO_LARGE:
      return "The message has more than 2^61 - 1 bytes.";
    case SHA256_WRONG_FORM:
      return "The text is not a digest of 64 digits in lowercase.";
    case SHA256_READ_FAILED:
      return "The stream could not be read to its end.";
    default:
      return "This number is no status of libsha256.";
  }
}
