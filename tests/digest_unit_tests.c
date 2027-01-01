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
 * @file digest_unit_tests.c
 * @brief The unit tests of the digests.
 *
 * Every expected digest comes from the hashlib of Python, and those of NIST's messages from NIST
 * too. Only a message that nobody can feed has its digest from a program of its own, which was
 * written from the standard and gives the digests of hashlib for 201 other messages.
 *
 * No test here hashes 4 GiB or more, where a length of 32 bits would be too small: it would take
 * about 20 seconds.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <test.h>
#include "../include/sha256.h"
#include "digest_unit_tests.h"
#include "hashing.h"

/**
 * Room for the name of a check.
 */
#define NAME_SIZE 256

/**
 * The largest number of times that a message repeats its text.
 */
#define MOST_REPEATS 1000000

/**
 * The longest message of the test that hashes one of each length: three blocks and some
 * bytes.
 */
#define LONGEST_SHORT_MESSAGE 200

/**
 * A message and its digest.
 */
struct digest_case {

  /**
   * What the message is, for the line of the check.
   *
   * @var const char *name.
   */
  const char *name;

  /**
   * The text that it repeats.
   *
   * @var const char *text.
   */
  const char *text;

  /**
   * How often.
   *
   * @var size_t repeat_count.
   */
  size_t repeat_count;

  /**
   * The digest as a text.
   *
   * @var const char *expected.
   */
  const char *expected;
};

/**
 * The messages. "abc" and the one of 56 bytes are the examples of NIST. The others have
 * the lengths where the padding and the blocks change: with 55 bytes, the length still
 * fits into the same block, and a block has 64.
 *
 * @see https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 */
static const struct digest_case digest_cases[] = {
  {"the message without bytes", "a", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
  {"abc", "abc", 1, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
  {"the 56 bytes of NIST", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 1, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
  {"one byte", "a", 1, "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
  {"55 bytes", "a", 55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
  {"56 bytes", "a", 56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
  {"63 bytes", "a", 63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"},
  {"64 bytes", "a", 64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
  {"65 bytes", "a", 65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"},
  {"a million bytes", "a", MOST_REPEATS, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
};

/**
 * The sizes of the pieces in which each message is given: one byte, less than a block, a
 * block, more than a block, and what a program reads from a file at once.
 */
static const size_t piece_sizes[] = {1, 7, 64, 100, 4096};

/**
 * Write a message.
 *
 * @param const struct digest_case *answer
 *   The message.
 * @param uint8_t *message_out
 *   Receives its bytes.
 *
 * @return size_t
 *   Their number.
 */
static size_t write_message(const struct digest_case *answer, uint8_t *message_out) {
  size_t text_length = strlen(answer->text);
  size_t length = text_length * answer->repeat_count;
  for (size_t i = 0; i < length; i++) {
    message_out[i] = (uint8_t)answer->text[i % text_length];
  }
  return length;
}

/**
 * Check the digest of a message, whole and in pieces of every size.
 *
 * @param struct sha256 *hasher
 *   The hasher, which has finished the messages before.
 * @param const struct digest_case *answer
 *   The message.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_digest(struct sha256 *hasher, const struct digest_case *answer) {
  static uint8_t message[MOST_REPEATS];
  size_t length = write_message(answer, message);
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status status = hash_in_pieces(hasher, message, length, MOST_REPEATS, hex);
  size_t failures = unit_test_report(answer->name, "the message is hashed at once", status == SHA256_OK);
  failures += unit_test_text(answer->name, hex, answer->expected);
  for (size_t i = 0; i < sizeof(piece_sizes) / sizeof(piece_sizes[0]); i++) {
    status = hash_in_pieces(hasher, message, length, piece_sizes[i], hex);
    int difference = strcmp(hex, answer->expected);
    char name[NAME_SIZE];
    snprintf(name, sizeof(name), "pieces of %zu bytes give the same digest", piece_sizes[i]);
    failures += unit_test_report(answer->name, name, status == SHA256_OK && difference == 0);
  }
  return failures;
}

/**
 * Check every message of the table with one hasher.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_digests(void) {
  struct sha256 hasher = sha256_start();
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(digest_cases) / sizeof(digest_cases[0]); i++) {
    failures += check_digest(&hasher, &digest_cases[i]);
  }
  return failures;
}

/**
 * Check one message of each length up to LONGEST_SHORT_MESSAGE. A second hasher takes
 * their digests, so one digest stands for all.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_every_length(void) {
  uint8_t message[LONGEST_SHORT_MESSAGE];
  memset(message, 'a', sizeof(message));
  struct sha256 hasher = sha256_start();
  struct sha256 collector = sha256_start();
  uint8_t digest[SHA256_DIGEST_SIZE];
  size_t failed_count = 0;
  for (size_t length = 0; length <= LONGEST_SHORT_MESSAGE; length++) {
    enum sha256_status hash_status = hash_at_once(&hasher, message, length, digest);
    enum sha256_status collect_status = sha256_update(&collector, digest, sizeof(digest));
    failed_count += (hash_status == SHA256_OK && collect_status == SHA256_OK) ? 0 : 1;
  }
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status status = hash_in_pieces(&collector, NULL, 0, 1, hex);
  int difference = strcmp(hex, "1be2d7d291484baf4c78d463a65b40a26c255b1946e5205eac8edad606a76fdd");
  return unit_test_report("one message of each length from 0 to 200 bytes", "all digests are right", failed_count == 0 && status == SHA256_OK && difference == 0);
}

/**
 * Cut a message in two at each place. Its bytes are all different, so a piece that is hashed
 * before the one in front of it gives another digest.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_every_cut(void) {
  uint8_t message[LONGEST_SHORT_MESSAGE];
  for (size_t i = 0; i < sizeof(message); i++) {
    message[i] = (uint8_t)i;
  }
  struct sha256 hasher = sha256_start();
  size_t wrong_count = 0;
  for (size_t place = 0; place <= sizeof(message); place++) {
    char hex[SHA256_HEX_SIZE] = "";
    enum sha256_status first_status = sha256_update(&hasher, message, place);
    enum sha256_status status = hash_in_pieces(&hasher, message + place, sizeof(message) - place, sizeof(message), hex);
    int difference = strcmp(hex, "1901da1c9f699b48f6b2636e65cbf73abf99d0441ef67f5c540a42f7051dec6f");
    wrong_count += (first_status == SHA256_OK && status == SHA256_OK && difference == 0) ? 0 : 1;
  }
  return unit_test_report("200 different bytes", "a cut at each place gives the same digest", wrong_count == 0);
}

/**
 * Check that sha256_final() right behind another one gives the digest of the message
 * without bytes, and that a piece without bytes changes nothing.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_no_bytes(void) {
  const uint8_t bytes[] = {'a', 'b', 'c'};
  struct sha256 hasher = sha256_start();
  enum sha256_status first_status = sha256_update(&hasher, bytes, 1);
  enum sha256_status null_status = sha256_update(&hasher, NULL, 0);
  enum sha256_status empty_status = sha256_update(&hasher, bytes, 0);
  bool is_taken = first_status == SHA256_OK && null_status == SHA256_OK && empty_status == SHA256_OK;
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status status = hash_in_pieces(&hasher, bytes + 1, 2, 2, hex);
  int difference = strcmp(hex, digest_cases[1].expected);
  bool is_right = status == SHA256_OK && difference == 0;
  size_t failures = unit_test_report("sha256_update()", "a piece without bytes changes nothing", is_taken && is_right);

  status = hash_in_pieces(&hasher, NULL, 0, 1, hex);
  difference = strcmp(hex, digest_cases[0].expected);
  failures += unit_test_report("sha256_final()", "a second call gives the digest of the message without bytes", status == SHA256_OK && difference == 0);
  return failures;
}

/**
 * Check a hasher of zeros, which nobody has started, with bytes and without them; and a copy in
 * the middle of a message, which goes on by itself.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_zeros_and_copy(void) {
  const uint8_t bytes[] = {'a', 'b', 'c'};
  struct sha256 hasher = {0};
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status empty_status = hash_in_pieces(&hasher, NULL, 0, 1, hex);
  size_t failures = unit_test_report("a hasher of zeros", "it is ready", empty_status == SHA256_OK);
  failures += unit_test_text("a hasher of zeros, without bytes", hex, digest_cases[0].expected);

  memset(&hasher, 0, sizeof(hasher));
  enum sha256_status first_status = sha256_update(&hasher, bytes, 2);
  struct sha256 copy = hasher;
  enum sha256_status other_status = hash_in_pieces(&copy, bytes, 1, 1, hex);
  failures += unit_test_text("a copy in the middle of a message", hex, "e124adcce1fb2f88e1ea799c3d0820845ed343e6c739e54131fcb3a56e4bc1bd");
  enum sha256_status status = hash_in_pieces(&hasher, bytes + 2, 1, 1, hex);
  bool is_done = first_status == SHA256_OK && other_status == SHA256_OK && status == SHA256_OK;
  failures += unit_test_report("a hasher of zeros and its copy", "both finish their message", is_done);
  return failures + unit_test_text("the hasher behind its copy", hex, digest_cases[1].expected);
}

/**
 * Check the order of the bytes in the length of the last block: each of the eight is another one.
 * The longest message, in refusal_unit_tests.c, has all its upper bits set.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_long_length(void) {
  struct sha256 hasher = start_hasher_behind(UINT64_C(0x0123456789abcdc0));
  char hex[SHA256_HEX_SIZE] = "";
  enum sha256_status status = hash_in_pieces(&hasher, NULL, 0, 1, hex);
  int difference = strcmp(hex, "14e29f5f71049569fe4c2dfbbd0aa6d24571afff9d5533b9781eebad8b9c114f");
  return unit_test_report("sha256_final()", "it hashes all eight bytes of the length", status == SHA256_OK && difference == 0);
}

/**
 * Check the digest of each message of the table as a text that comes with the end of the
 * message. The place for the text is full of another character before, so a zero byte that
 * was there by chance can't pass.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_final_texts(void) {
  static uint8_t message[MOST_REPEATS];
  struct sha256 hasher = sha256_start();
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(digest_cases) / sizeof(digest_cases[0]); i++) {
    const struct digest_case *answer = &digest_cases[i];
    size_t length = write_message(answer, message);
    char hex[SHA256_HEX_SIZE];
    memset(hex, 'x', sizeof(hex));
    enum sha256_status update_status = sha256_update(&hasher, message, length);
    enum sha256_status status = sha256_final_hex(&hasher, hex);
    int difference = memcmp(hex, answer->expected, sizeof(hex));
    bool is_right = update_status == SHA256_OK && status == SHA256_OK && difference == 0;
    failures += unit_test_report(answer->name, "sha256_final_hex() writes the same digest", is_right);
  }
  return failures;
}

/**
 * Check sha256_hash() with each message of the table, and without one.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_one_call(void) {
  static uint8_t message[MOST_REPEATS];
  uint8_t digest[SHA256_DIGEST_SIZE] = {0};
  char hex[SHA256_HEX_SIZE] = "";
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(digest_cases) / sizeof(digest_cases[0]); i++) {
    const struct digest_case *answer = &digest_cases[i];
    size_t length = write_message(answer, message);
    enum sha256_status status = sha256_hash(message, length, digest);
    enum sha256_status hex_status = sha256_to_hex(digest, hex);
    int difference = strcmp(hex, answer->expected);
    failures += unit_test_report(answer->name, "sha256_hash() gives the same digest", status == SHA256_OK && hex_status == SHA256_OK && difference == 0);
  }
  enum sha256_status status = sha256_hash(NULL, 0, digest);
  enum sha256_status hex_status = sha256_to_hex(digest, hex);
  int difference = strcmp(hex, digest_cases[0].expected);
  return failures + unit_test_report("sha256_hash()", "the data may be NULL when the length is 0", status == SHA256_OK && hex_status == SHA256_OK && difference == 0);
}

/**
 * Check sha256_hash_hex() with each message of the table, and without one. The place for the
 * text is full of another character before, so a zero byte that was there by chance can't pass.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_one_call_for_text(void) {
  static uint8_t message[MOST_REPEATS];
  char hex[SHA256_HEX_SIZE];
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(digest_cases) / sizeof(digest_cases[0]); i++) {
    const struct digest_case *answer = &digest_cases[i];
    size_t length = write_message(answer, message);
    memset(hex, 'x', sizeof(hex));
    enum sha256_status status = sha256_hash_hex(message, length, hex);
    int difference = memcmp(hex, answer->expected, sizeof(hex));
    failures += unit_test_report(answer->name, "sha256_hash_hex() writes the same digest", status == SHA256_OK && difference == 0);
  }
  memset(hex, 'x', sizeof(hex));
  enum sha256_status status = sha256_hash_hex(NULL, 0, hex);
  int difference = memcmp(hex, digest_cases[0].expected, sizeof(hex));
  return failures + unit_test_report("sha256_hash_hex()", "the data may be NULL when the length is 0", status == SHA256_OK && difference == 0);
}

/** {@inheritdoc} */
size_t run_digest_unit_tests(void) {
  size_t failures = check_digests();
  failures += check_final_texts();
  failures += check_one_call();
  failures += check_one_call_for_text();
  failures += check_every_length();
  failures += check_every_cut();
  failures += check_no_bytes();
  failures += check_zeros_and_copy();
  failures += check_long_length();
  return failures;
}
