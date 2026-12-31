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
 * @file sha256_status_codes.h
 * @brief Everything that a call of this library can answer, and a sentence for each answer.
 */

#ifndef SHA256_STATUS_CODES_H
#define SHA256_STATUS_CODES_H

/**
 * How a call ended. After every answer but the first one, no digest and no text is written.
 */
enum sha256_status {

  /**
   * It worked.
   */
  SHA256_OK = 0,

  /**
   * The call is wrong: something that it needs is NULL, such as the place for the digest, or
   * the data of a length above 0.
   */
  SHA256_BAD_ARGUMENT = 1,

  /**
   * The message has more than 2^61 - 1 bytes. The standard ends a message there (FIPS 180-4, 1).
   */
  SHA256_TOO_LARGE = 2,

  /**
   * The text isn't a digest as sha256_to_hex() writes it: 64 digits in lowercase.
   */
  SHA256_WRONG_FORM = 3,

  /**
   * The stream could not be read to its end. The system has a number for the reason.
   */
  SHA256_READ_FAILED = 4,
};

/**
 * Give the sentence for a status, for a message of the program.
 *
 * @param enum sha256_status status
 *   The status.
 *
 * @return const char*
 *   The sentence, in English and with its point. It stays as long as the program. A number that
 *   is no status has a sentence too, so the answer is never NULL.
 */
const char* sha256_status_text(enum sha256_status status);

#endif // SHA256_STATUS_CODES_H
