/**
 * @file hex_unit_tests.c
 * @brief The unit tests of sha256_to_hex().
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <test.h>
#include "../include/sha256.h"
#include "hex_unit_tests.h"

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
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_text(void) {
  char hex[SHA256_HEX_SIZE];
  memset(hex, 'x', sizeof(hex));
  int status = sha256_to_hex(digest, hex);
  int difference = memcmp(hex, digest_hex, sizeof(hex));
  return unit_test_report("sha256_to_hex()", status == 0 && difference == 0, "it writes 64 digits and a zero byte");
}

/**
 * Check a text that is written over its own digest, wherever the digest lies: from right
 * before the text to right behind it.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_text_over_digest(void) {
  int failed_count = 0;
  for (size_t place = 0; place <= SHA256_DIGEST_SIZE + SHA256_HEX_SIZE; place++) {
    char memory[SHA256_DIGEST_SIZE + SHA256_HEX_SIZE + SHA256_DIGEST_SIZE] = "";
    memcpy(memory + place, digest, sizeof(digest));
    char *hex = memory + SHA256_DIGEST_SIZE;
    int status = sha256_to_hex((const uint8_t *)memory + place, hex);
    int difference = memcmp(hex, digest_hex, sizeof(digest_hex));
    failed_count += (status == 0 && difference == 0) ? 0 : 1;
  }
  return unit_test_report("sha256_to_hex()", failed_count == 0, "the text may be written over its digest");
}

/**
 * Check the calls without a digest, and without a place for the text.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_null(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  int no_digest = sha256_to_hex(NULL, hex);
  int no_place = sha256_to_hex(digest, NULL);
  int difference = strcmp(hex, "untouched");
  int failures = unit_test_report("sha256_to_hex()", no_digest == 1 && difference == 0, "it refuses to work without a digest, and writes nothing");
  failures += unit_test_report("sha256_to_hex()", no_place == 1, "it refuses to work without a place for the text");
  return failures;
}

/** {@inheritdoc} */
int run_hex_unit_tests(void) {
  int failures = check_text();
  failures += check_text_over_digest();
  failures += check_null();
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
