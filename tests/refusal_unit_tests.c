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
 * @file refusal_unit_tests.c
 * @brief The unit tests of what the library refuses, and of what comes after it.
 *
 * Nobody can feed the longest message. So a test that needs it lets the hasher count bytes that
 * it never got, with start_hasher_behind().
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <test.h>
#include "../include/sha256.h"
#include "../src/hasher.h"
#include "hashing.h"
#include "refusal_unit_tests.h"

/**
 * The largest number of bytes in a message: 2^64 - 1 bits are 2^61 - 1 whole bytes.
 */
#define LONGEST_LENGTH (UINT64_MAX / 8)

/**
 * What a digest and a text hold before a call that must not write them.
 */
#define UNTOUCHED 0x77

/**
 * The bytes of the messages here.
 */
static const uint8_t abc[] = {'a', 'b', 'c'};

/**
 * The digest of "abc", the first example of NIST.
 */
static const char abc_hex[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/**
 * A piece of a message that has to be refused.
 */
struct refused_piece {

  /**
   * What is wrong with it, for the line of the check.
   *
   * @var const char *name.
   */
  const char *name;

  /**
   * The number of bytes that the message has before.
   *
   * @var uint64_t earlier_length.
   */
  uint64_t earlier_length;

  /**
   * The bytes of the piece, or NULL.
   *
   * @var const uint8_t *data.
   */
  const uint8_t *data;

  /**
   * The length of the piece.
   *
   * @var size_t length.
   */
  size_t length;

  /**
   * Why it is refused.
   *
   * @var enum sha256_status expected.
   */
  enum sha256_status expected;
};

/**
 * The refused pieces.
 */
static const struct refused_piece refused_pieces[] = {
  {"a length without data", 0, NULL, 3, SHA256_BAD_ARGUMENT},
  {"a byte after the longest message", LONGEST_LENGTH, abc, 1, SHA256_TOO_LARGE},
  {"two bytes where only one fits", LONGEST_LENGTH - 1, abc, 2, SHA256_TOO_LARGE},
  {"a length that makes the sum wrap around", SHA256_BLOCK_SIZE, abc, SIZE_MAX, SHA256_TOO_LARGE},
};

/**
 * Tell whether every byte of a digest is still UNTOUCHED.
 *
 * @param const uint8_t *digest
 *   The digest.
 *
 * @return bool
 *   Whether it is so.
 */
static bool is_digest_untouched(const uint8_t *digest) {
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    if (digest[i] != UNTOUCHED) {
      return false;
    }
  }
  return true;
}

/**
 * Check that a hasher gives the digest of "abc", when it gets the rest of these bytes.
 *
 * @param const char *name
 *   What happened to the hasher before.
 * @param struct sha256 *hasher
 *   The hasher.
 * @param size_t earlier_count
 *   How many of the three bytes it has already.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_abc(const char *name, struct sha256 *hasher, size_t earlier_count) {
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status status = hash_in_pieces(hasher, abc + earlier_count, sizeof(abc) - earlier_count, sizeof(abc), hex);
  int difference = strcmp(hex, abc_hex);
  return unit_test_report(name, "the hasher gives the digest of \"abc\"", status == SHA256_OK && difference == 0);
}

/**
 * Check one refused piece: the rest of the message is refused for the same reason, there is no
 * digest, and the next message is right.
 *
 * @param const struct refused_piece *piece
 *   The piece.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_refused_piece(const struct refused_piece *piece) {
  struct sha256 hasher = start_hasher_behind(piece->earlier_length);
  enum sha256_status status = sha256_update(&hasher, piece->data, piece->length);
  enum sha256_status next_status = sha256_update(&hasher, abc, 1);
  enum sha256_status empty_status = sha256_update(&hasher, NULL, 0);
  enum sha256_status other_status = sha256_update(&hasher, NULL, 1);
  bool is_same_answer = next_status == piece->expected && empty_status == piece->expected && other_status == piece->expected;
  size_t failures = unit_test_report(piece->name, "the piece is refused for its reason", status == piece->expected);
  failures += unit_test_report(piece->name, "every piece after it has the same answer", is_same_answer);

  uint8_t digest[SHA256_DIGEST_SIZE];
  memset(digest, UNTOUCHED, sizeof(digest));
  enum sha256_status final_status = sha256_final(&hasher, digest);
  bool is_untouched = is_digest_untouched(digest);
  failures += unit_test_report(piece->name, "sha256_final() reports it, and writes nothing", final_status == piece->expected && is_untouched);
  failures += check_abc(piece->name, &hasher, 0);
  return failures;
}

/**
 * Check that sha256_final_hex() writes no text after a refused piece, and that the next
 * message is right.
 *
 * @param const struct refused_piece *piece
 *   The piece.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_text_after_refusal(const struct refused_piece *piece) {
  struct sha256 hasher = start_hasher_behind(piece->earlier_length);
  enum sha256_status update_status = sha256_update(&hasher, piece->data, piece->length);
  char hex[SHA256_HEX_SIZE] = "untouched";
  enum sha256_status final_status = sha256_final_hex(&hasher, hex);
  int difference = strcmp(hex, "untouched");
  bool is_reported = update_status == piece->expected && final_status == piece->expected;
  size_t failures = unit_test_report(piece->name, "sha256_final_hex() reports it, and writes nothing", is_reported && difference == 0);

  enum sha256_status next_status = sha256_update(&hasher, abc, sizeof(abc));
  enum sha256_status status = sha256_final_hex(&hasher, hex);
  difference = strcmp(hex, abc_hex);
  failures += unit_test_report(piece->name, "sha256_final_hex() gives the text of the next message", next_status == SHA256_OK && status == SHA256_OK && difference == 0);
  return failures;
}

/**
 * Check the end of the longest message: its last byte is taken, and then only a piece
 * without bytes. Its length in bits is 2^64 - 8, so its digest needs the upper bits of the
 * length too. The expected one comes from a program of its own, written from the standard.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_longest_message(void) {
  struct sha256 hasher = start_hasher_behind(LONGEST_LENGTH - 1);
  enum sha256_status status = sha256_update(&hasher, abc, 1);
  enum sha256_status empty_status = sha256_update(&hasher, abc, 0);
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status final_status = hash_in_pieces(&hasher, NULL, 0, 1, hex);
  size_t failures = unit_test_report("sha256_update()", "it takes the last byte of the longest message, and then a piece without bytes", status == SHA256_OK && empty_status == SHA256_OK);
  failures += unit_test_report("sha256_final()", "it finishes the longest message", final_status == SHA256_OK);
  failures += unit_test_text("the digest of the longest message", hex, "9fb0f53713d2224348dc9ebf69d70dd6e52ccfc561587f3b2d5fcb5c6d6b1d6e");
  return failures;
}

/**
 * Check the calls without a hasher, and sha256_final() without a place for the digest,
 * after which the message goes on.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_null(void) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  enum sha256_status status = sha256_update(NULL, abc, 1);
  size_t failures = unit_test_report("sha256_update()", "it refuses to work without a hasher", status == SHA256_BAD_ARGUMENT);
  status = sha256_final(NULL, digest);
  failures += unit_test_report("sha256_final()", "it refuses to work without a hasher", status == SHA256_BAD_ARGUMENT);

  struct sha256 hasher = sha256_start();
  status = sha256_update(&hasher, abc, 2);
  enum sha256_status final_status = sha256_final(&hasher, NULL);
  failures += unit_test_report("sha256_final()", "it refuses to work without a place for the digest", status == SHA256_OK && final_status == SHA256_BAD_ARGUMENT);
  failures += check_abc("after sha256_final() without a place", &hasher, 2);
  return failures;
}

/**
 * Check sha256_final_hex() without a hasher, and without a place for the text, after which
 * the message goes on.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_null_text(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  enum sha256_status status = sha256_final_hex(NULL, hex);
  int difference = strcmp(hex, "untouched");
  size_t failures = unit_test_report("sha256_final_hex()", "it refuses to work without a hasher, and writes nothing", status == SHA256_BAD_ARGUMENT && difference == 0);

  struct sha256 hasher = sha256_start();
  status = sha256_update(&hasher, abc, 2);
  enum sha256_status final_status = sha256_final_hex(&hasher, NULL);
  failures += unit_test_report("sha256_final_hex()", "it refuses to work without a place for the text", status == SHA256_OK && final_status == SHA256_BAD_ARGUMENT);
  failures += check_abc("after sha256_final_hex() without a place", &hasher, 2);
  return failures;
}

/**
 * Check a message that sha256_hash() has to refuse: it writes nothing.
 *
 * @param const uint8_t *data
 *   The bytes, or NULL.
 * @param size_t length
 *   Their number.
 * @param enum sha256_status expected
 *   Why it is refused.
 * @param const char *name
 *   What is wrong with them.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_refused_message(const uint8_t *data, size_t length, enum sha256_status expected, const char *name) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  memset(digest, UNTOUCHED, sizeof(digest));
  enum sha256_status status = sha256_hash(data, length, digest);
  bool is_untouched = is_digest_untouched(digest);
  return unit_test_report("sha256_hash()", name, status == expected && is_untouched);
}

/**
 * Check what sha256_hash() refuses. The messages that are too long are refused before a byte is
 * read, so three bytes are enough for them.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_refused_messages(void) {
  size_t failures = check_refused_message(NULL, 3, SHA256_BAD_ARGUMENT, "it refuses a length without data, and writes nothing");
  failures += check_refused_message(abc, (size_t)LONGEST_LENGTH + 1, SHA256_TOO_LARGE, "it refuses a message of one byte too many, and writes nothing");
  failures += check_refused_message(abc, SIZE_MAX, SHA256_TOO_LARGE, "it refuses the largest length, and writes nothing");
  enum sha256_status status = sha256_hash(abc, sizeof(abc), NULL);

  // The missing place is named first, also when the message is too long.
  enum sha256_status long_status = sha256_hash(abc, SIZE_MAX, NULL);
  return failures + unit_test_report("sha256_hash()", "it refuses to work without a place for the digest", status == SHA256_BAD_ARGUMENT && long_status == SHA256_BAD_ARGUMENT);
}

/**
 * Check a message that sha256_hash_hex() has to refuse: it writes nothing.
 *
 * @param const uint8_t *data
 *   The bytes, or NULL.
 * @param size_t length
 *   Their number.
 * @param enum sha256_status expected
 *   Why it is refused.
 * @param const char *name
 *   What is wrong with them.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_refused_text(const uint8_t *data, size_t length, enum sha256_status expected, const char *name) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  enum sha256_status status = sha256_hash_hex(data, length, hex);
  int difference = strcmp(hex, "untouched");
  return unit_test_report("sha256_hash_hex()", name, status == expected && difference == 0);
}

/**
 * Check that sha256_hash_hex() refuses what sha256_hash() refuses.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_refused_texts(void) {
  size_t failures = check_refused_text(NULL, 3, SHA256_BAD_ARGUMENT, "it refuses a length without data, and writes nothing");
  failures += check_refused_text(abc, (size_t)LONGEST_LENGTH + 1, SHA256_TOO_LARGE, "it refuses a message of one byte too many, and writes nothing");
  enum sha256_status status = sha256_hash_hex(abc, sizeof(abc), NULL);
  return failures + unit_test_report("sha256_hash_hex()", "it refuses to work without a place for the text", status == SHA256_BAD_ARGUMENT);
}

/**
 * Check a stream with the last bytes of the longest message, and one with a byte more. Nobody can
 * feed the bytes before.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_longest_stream(void) {
  FILE *stream = tmpfile();
  if (stream == NULL) {
    return unit_test_report("the longest stream", "the test's own file", false);
  }
  static const uint64_t missing_counts[] = {3, 2};
  size_t written_length = fwrite(abc, 1, sizeof(abc), stream);
  size_t failures = unit_test_report("the longest stream", "its last three bytes are in a file", written_length == sizeof(abc));
  for (size_t i = 0; i < sizeof(missing_counts) / sizeof(missing_counts[0]); i++) {
    int seek_status = fseek(stream, 0, SEEK_SET);
    struct sha256 hasher = start_hasher_behind(LONGEST_LENGTH - missing_counts[i]);
    int system_error = 0;
    enum sha256_status status = sha256_internal_take_stream(&hasher, stream, &system_error);
    enum sha256_status expected_status = (missing_counts[i] == 3) ? SHA256_OK : SHA256_TOO_LARGE;
    bool is_right = seek_status == 0 && status == expected_status && system_error == 0;
    failures += unit_test_report("three bytes of a stream", (expected_status == SHA256_OK) ? "they fill the longest message" : "they are refused when only two fit", is_right);
  }
  (void)fclose(stream); // It was only read since fseek().
  return failures;
}

/** {@inheritdoc} */
size_t run_refusal_unit_tests(void) {
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(refused_pieces) / sizeof(refused_pieces[0]); i++) {
    failures += check_refused_piece(&refused_pieces[i]);
    failures += check_text_after_refusal(&refused_pieces[i]);
  }
  failures += check_refused_messages();
  failures += check_refused_texts();
  failures += check_longest_message();
  failures += check_longest_stream();
  failures += check_null();
  failures += check_null_text();
  return failures;
}
