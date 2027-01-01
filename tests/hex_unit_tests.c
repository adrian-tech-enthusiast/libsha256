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
 * @file hex_unit_tests.c
 * @brief The unit tests of sha256_to_hex(), sha256_read_hex() and sha256_read_whole_hex().
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <test.h>
#include "../include/sha256.h"
#include "hex_unit_tests.h"

/**
 * Room for the name of a check, which can have the longest text of the table in it.
 */
#define NAME_SIZE 256

/**
 * A digest that has every digit in both halves of a byte.
 */
static const uint8_t digest[SHA256_DIGEST_SIZE] = {
  0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
  0x00, 0xff, 0x0f, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
};

/**
 * Its text.
 */
static const char digest_hex[SHA256_HEX_SIZE] = "0123456789abcdeffedcba987654321000ff0ff0112233445566778899aabbcc";

/**
 * Check the text of a digest, and the zero byte at its end.
 *
 * The place for the text is full of another character before, so a zero byte that was
 * there by chance can't pass.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_text(void) {
  char hex[SHA256_HEX_SIZE];
  memset(hex, 'x', sizeof(hex));
  enum sha256_status status = sha256_to_hex(digest, hex);
  int difference = memcmp(hex, digest_hex, sizeof(hex));
  return unit_test_report("sha256_to_hex()", "it writes 64 digits and a zero byte", status == SHA256_OK && difference == 0);
}

/**
 * Check a text that is written over its own digest, wherever the digest lies: from right
 * before the text to right behind it.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_text_over_digest(void) {
  size_t failed_count = 0;
  for (size_t place = 0; place <= SHA256_DIGEST_SIZE + SHA256_HEX_SIZE; place++) {
    char memory[SHA256_DIGEST_SIZE + SHA256_HEX_SIZE + SHA256_DIGEST_SIZE] = "";
    memcpy(memory + place, digest, sizeof(digest));
    char *hex = memory + SHA256_DIGEST_SIZE;
    enum sha256_status status = sha256_to_hex((const uint8_t *)memory + place, hex);
    int difference = memcmp(hex, digest_hex, sizeof(digest_hex));
    failed_count += (status == SHA256_OK && difference == 0) ? 0 : 1;
  }
  return unit_test_report("sha256_to_hex()", "the text may be written over its digest", failed_count == 0);
}

/**
 * Check the calls without a digest, and without a place for the text.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_null(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  enum sha256_status no_digest = sha256_to_hex(NULL, hex);
  enum sha256_status no_place = sha256_to_hex(digest, NULL);
  int difference = strcmp(hex, "untouched");
  size_t failures = unit_test_report("sha256_to_hex()", "it refuses to work without a digest, and writes nothing", no_digest == SHA256_BAD_ARGUMENT && difference == 0);
  failures += unit_test_report("sha256_to_hex()", "it refuses to work without a place for the text", no_place == SHA256_BAD_ARGUMENT);
  return failures;
}

/**
 * A text, and how many of its characters are a digest.
 */
struct read_case {

  /**
   * What the case is, for the line of the check.
   *
   * @var const char *name.
   */
  const char *name;

  /**
   * The text.
   *
   * @var const char *text.
   */
  const char *text;

  /**
   * What stands behind the digest. NULL when the text has to be refused.
   *
   * @var const char *rest.
   */
  const char *rest;
};

/**
 * The first 63 digits of the digest above, without the "c" at the end. The digit 0 stands at
 * the places 0, 31 and 32, among others.
 */
#define DIGITS_63 "0123456789abcdeffedcba987654321000ff0ff0112233445566778899aabbc"

/**
 * The texts. Where one digit is wrong, the character before or behind a range of digits
 * stands there: "/" is before "0", ":" behind "9", the backquote before "a", and "g" behind "f".
 */
static const struct read_case read_cases[] = {
  {"a digest alone is read", DIGITS_63 "c", ""},
  {"a digest with a file name behind it is read", DIGITS_63 "c  file.txt", "  file.txt"},
  {"a digest at the end of a line is read", DIGITS_63 "c\nabc", "\nabc"},
  {"a letter behind the digest that is no digit is left", DIGITS_63 "cg", "g"},
  {"the empty text is refused", "", NULL},
  {"63 digits are refused", DIGITS_63, NULL},
  {"63 digits and a space are refused", DIGITS_63 " ", NULL},
  {"65 digits are refused", DIGITS_63 "c0", NULL},
  {"a 65th digit in uppercase is refused", DIGITS_63 "cA", NULL},
  {"128 digits are refused", DIGITS_63 "c" DIGITS_63 "c", NULL},
  {"a digit in uppercase is refused", DIGITS_63 "C", NULL},
  {"a slash at the end is refused", DIGITS_63 "/", NULL},
  {"a colon at the end is refused", DIGITS_63 ":", NULL},
  {"a backquote at the end is refused", DIGITS_63 "`", NULL},
  {"a g at the end is refused", DIGITS_63 "g", NULL},
  {"a space before the digest is refused", " " DIGITS_63 "c", NULL},
  {"a backslash before the digest is refused", "\\" DIGITS_63 "c  a\\\\b", NULL},
};

/**
 * Read every text of the table. After a refusal, both places must be as they were.
 *
 * The place for the digits is full of another character before, so a zero byte that was
 * there by chance can't pass.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_reading(void) {
  char untouched_hex[SHA256_HEX_SIZE];
  memset(untouched_hex, 'x', sizeof(untouched_hex));
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(read_cases) / sizeof(read_cases[0]); i++) {
    const struct read_case *known = &read_cases[i];
    bool is_digest = (known->rest != NULL);
    enum sha256_status expected_status = is_digest ? SHA256_OK : SHA256_WRONG_FORM;
    char hex[SHA256_HEX_SIZE];
    memcpy(hex, untouched_hex, sizeof(hex));
    const char *rest = "untouched";
    enum sha256_status status = sha256_read_hex(known->text, hex, &rest);
    const char *expected_hex = is_digest ? digest_hex : untouched_hex;
    const char *expected_rest = is_digest ? known->rest : "no rest";
    const char *read_rest = (rest != NULL) ? rest : "no rest";
    int hex_difference = memcmp(hex, expected_hex, sizeof(hex));
    int rest_difference = strcmp(read_rest, expected_rest);
    bool is_right = hex_difference == 0 && rest_difference == 0;
    failures += unit_test_report("sha256_read_hex()", known->name, status == expected_status && is_right);
  }
  return failures;
}

/**
 * Check that the rest is a place in the text itself, and that a missing argument is refused.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_reading_arguments(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  const char *rest = "untouched";
  const char *other_rest = "untouched";
  enum sha256_status no_text = sha256_read_hex(NULL, hex, &rest);
  enum sha256_status no_place = sha256_read_hex(digest_hex, NULL, &other_rest);
  enum sha256_status no_rest = sha256_read_hex(digest_hex, hex, NULL);
  int difference = strcmp(hex, "untouched");
  bool has_no_rest = rest == NULL && other_rest == NULL;
  size_t failures = unit_test_report("sha256_read_hex()", "it refuses to work without a text", no_text == SHA256_BAD_ARGUMENT);
  failures += unit_test_report("sha256_read_hex()", "it refuses to work without a place for the digest", no_place == SHA256_BAD_ARGUMENT);
  failures += unit_test_report("sha256_read_hex()", "it refuses to work without a place for the rest", no_rest == SHA256_BAD_ARGUMENT);
  failures += unit_test_report("sha256_read_hex()", "without an argument, there is no digest and no rest", difference == 0 && has_no_rest);
  enum sha256_status status = sha256_read_hex(digest_hex, hex, &rest);
  failures += unit_test_report("sha256_read_hex()", "the rest is a place in the text itself", status == SHA256_OK && rest == &digest_hex[SHA256_HEX_SIZE - 1]);
  return failures;
}

/**
 * Read every text of the table as one that has to be a digest and nothing else. After a refusal,
 * the place for the digits must be as it was.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_reading_whole_texts(void) {
  char untouched_hex[SHA256_HEX_SIZE];
  memset(untouched_hex, 'x', sizeof(untouched_hex));
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(read_cases) / sizeof(read_cases[0]); i++) {
    const struct read_case *known = &read_cases[i];
    bool is_whole_digest = known->rest != NULL && known->rest[0] == '\0';
    enum sha256_status expected_status = is_whole_digest ? SHA256_OK : SHA256_WRONG_FORM;
    const char *expected_hex = is_whole_digest ? digest_hex : untouched_hex;
    char hex[SHA256_HEX_SIZE];
    memcpy(hex, untouched_hex, sizeof(hex));
    enum sha256_status status = sha256_read_whole_hex(known->text, hex);
    int difference = memcmp(hex, expected_hex, sizeof(hex));
    char name[NAME_SIZE];
    (void)snprintf(name, sizeof(name), "%s: \"%s\"", is_whole_digest ? "it reads" : "it refuses, and writes nothing for", known->text); // It fits.
    failures += unit_test_report("sha256_read_whole_hex()", name, status == expected_status && difference == 0);
  }
  return failures;
}

/**
 * Check that a missing argument of sha256_read_whole_hex() is refused.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_reading_whole_arguments(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  enum sha256_status no_text = sha256_read_whole_hex(NULL, hex);
  enum sha256_status no_place = sha256_read_whole_hex(digest_hex, NULL);
  int difference = strcmp(hex, "untouched");
  size_t failures = unit_test_report("sha256_read_whole_hex()", "it refuses to work without a text, and writes nothing", no_text == SHA256_BAD_ARGUMENT && difference == 0);
  return failures + unit_test_report("sha256_read_whole_hex()", "it refuses to work without a place for the digest", no_place == SHA256_BAD_ARGUMENT);
}

/** {@inheritdoc} */
size_t run_hex_unit_tests(void) {
  size_t failures = check_text();
  failures += check_text_over_digest();
  failures += check_null();
  failures += check_reading();
  failures += check_reading_arguments();
  failures += check_reading_whole_texts();
  failures += check_reading_whole_arguments();
  return failures;
}
