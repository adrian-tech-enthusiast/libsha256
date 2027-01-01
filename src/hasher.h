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
 * @file hasher.h
 * @brief Two steps of a hasher that the tests call by themselves.
 *
 * Only hasher.c uses them, and the tests that need a message which is too long to be fed: they set
 * its length by hand.
 */

#ifndef HASHER_H
#define HASHER_H

#include <stdio.h>
#include "../include/sha256.h"

/**
 * Give a hasher the initial hash value (5.3.3) when its message has no byte yet. So a hasher of
 * zeros is a right one too.
 *
 * It is here for a test, which lets a hasher count bytes that it never got.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 */
void sha256_internal_begin_message(struct sha256 *hasher);

/**
 * Give a hasher the bytes from where a stream stands to its end.
 *
 * It is here for a test, which can't make a stream that is too long.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param FILE *stream
 *   The stream.
 *
 * @param int *system_error_out
 *   Receives the system's number for the reason when a read fails.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_TOO_LARGE or SHA256_READ_FAILED.
 */
enum sha256_status sha256_internal_take_stream(struct sha256 *hasher, FILE *stream, int *system_error_out);

#endif // HASHER_H
