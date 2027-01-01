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
 * @file hex.c
 * @brief Write a digest as a text, also that of a whole message, and read such a text.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../include/sha256.h"

/**
 * The digits of a digest's text, in lowercase as sha256sum writes them.
 */
static const char hex_digits[] = "0123456789abcdef";

/**
 * Every hexadecimal digit, also in uppercase as other programs write them.
 */
static const char all_hex_digits[] = "0123456789abcdefABCDEF";

/** {@inheritdoc} */
enum sha256_status sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE]) {
  if (digest == NULL || hex_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }

  // The text may be written over the digest, so the digest is read first.
  uint8_t bytes[SHA256_DIGEST_SIZE];
  memcpy(bytes, digest, sizeof(bytes));
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    unsigned upper_half = bytes[i] >> 4;
    unsigned lower_half = bytes[i] & 0x0F;
    hex_out[2 * i] = hex_digits[upper_half];
    hex_out[2 * i + 1] = hex_digits[lower_half];
  }
  hex_out[2 * SHA256_DIGEST_SIZE] = '\0';
  return SHA256_OK;
}

/** {@inheritdoc} */
enum sha256_status sha256_read_hex(const char *text, char hex_out[SHA256_HEX_SIZE], const char **rest_out) {
  if (rest_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }
  *rest_out = NULL;
  if (text == NULL || hex_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }

  // Both counts have to be 64: with 64 in lowercase, a digit in uppercase can still follow.
  size_t digit_count = SHA256_HEX_SIZE - 1;
  size_t lowercase_count = strspn(text, hex_digits);
  size_t count = strspn(text, all_hex_digits);
  if (lowercase_count != digit_count || count != digit_count) {
    return SHA256_WRONG_FORM;
  }
  memcpy(hex_out, text, digit_count);
  hex_out[digit_count] = '\0';
  *rest_out = &text[digit_count];
  return SHA256_OK;
}

/** {@inheritdoc} */
enum sha256_status sha256_read_whole_hex(const char *text, char hex_out[SHA256_HEX_SIZE]) {
  if (text == NULL || hex_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }

  // The digits go into a place of their own first, because a refused text leaves hex_out alone.
  char digits[SHA256_HEX_SIZE];
  const char *rest;
  enum sha256_status status = sha256_read_hex(text, digits, &rest);
  if (status != SHA256_OK || rest[0] != '\0') {
    return SHA256_WRONG_FORM;
  }
  memcpy(hex_out, digits, sizeof(digits));
  return SHA256_OK;
}

/** {@inheritdoc} */
enum sha256_status sha256_final_hex(struct sha256 *hasher, char hex_out[SHA256_HEX_SIZE]) {
  // Without a place for the text the message has to stay, so it isn't finished.
  if (hex_out == NULL) {
    return SHA256_BAD_ARGUMENT;
  }
  uint8_t digest[SHA256_DIGEST_SIZE];
  enum sha256_status status = sha256_final(hasher, digest);
  return (status == SHA256_OK) ? sha256_to_hex(digest, hex_out) : status;
}

/** {@inheritdoc} */
enum sha256_status sha256_hash_hex(const void *data, size_t length, char hex_out[SHA256_HEX_SIZE]) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  enum sha256_status status = sha256_hash(data, length, digest);
  return (status == SHA256_OK) ? sha256_to_hex(digest, hex_out) : status;
}

/** {@inheritdoc} */
enum sha256_status sha256_hash_stream_hex(FILE *stream, char hex_out[SHA256_HEX_SIZE], int *system_error_out) {
  // Without a place for the text nothing is read: a pipe gives its bytes only once.
  uint8_t digest[SHA256_DIGEST_SIZE];
  uint8_t *digest_place = (hex_out != NULL) ? digest : NULL;
  enum sha256_status status = sha256_hash_stream(stream, digest_place, system_error_out);
  return (status == SHA256_OK) ? sha256_to_hex(digest, hex_out) : status;
}
