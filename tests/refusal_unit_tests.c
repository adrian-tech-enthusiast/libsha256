/**
 * @file refusal_unit_tests.c
 * @brief The unit tests of what the library refuses, and of what comes after it.
 *
 * Nobody can feed the longest message. So a test that needs it sets the length of the
 * hasher by hand, with the header of `src/`.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <test.h>
#include "../src/hasher.h"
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
};

/**
 * The refused pieces.
 */
static const struct refused_piece refused_pieces[] = {
  {"a length without data", 0, NULL, 3},
  {"a byte after the longest message", LONGEST_LENGTH, abc, 1},
  {"two bytes where only one fits", LONGEST_LENGTH - 1, abc, 2},
  {"a length that makes the sum wrap around", SHA256_BLOCK_SIZE, abc, SIZE_MAX},
};

/**
 * Tell whether every byte of a digest is still UNTOUCHED.
 *
 * @param const uint8_t *digest
 *   The digest.
 *
 * @return int
 *   1 when it is so, otherwise 0.
 */
static int is_digest_untouched(const uint8_t *digest) {
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    if (digest[i] != UNTOUCHED) {
      return 0;
    }
  }
  return 1;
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
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_abc(const char *name, struct sha256 *hasher, size_t earlier_count) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  char hex[SHA256_HEX_SIZE] = "";
  int status = sha256_update(hasher, abc + earlier_count, sizeof(abc) - earlier_count);
  status += sha256_final(hasher, digest);
  status += sha256_to_hex(digest, hex);
  int difference = strcmp(hex, abc_hex);
  return unit_test_report(name, status == 0 && difference == 0, "the hasher gives the digest of \"abc\"");
}

/**
 * Check one refused piece: the rest of the message is refused too, there is no digest,
 * and the next message is right.
 *
 * @param const struct refused_piece *piece
 *   The piece.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_refused_piece(const struct refused_piece *piece) {
  struct sha256 *hasher = sha256_create();
  if (hasher == NULL) {
    return unit_test_report(piece->name, 0, "the test has its hasher");
  }
  hasher->total_length = piece->earlier_length;
  int status = sha256_update(hasher, piece->data, piece->length);
  int next_status = sha256_update(hasher, abc, 1);
  int empty_status = sha256_update(hasher, NULL, 0);
  int failures = unit_test_report(piece->name, status == 1, "the piece is refused");
  failures += unit_test_report(piece->name, next_status == 1 && empty_status == 1, "every piece after it is refused too");

  uint8_t digest[SHA256_DIGEST_SIZE];
  memset(digest, UNTOUCHED, sizeof(digest));
  int final_status = sha256_final(hasher, digest);
  int is_untouched = is_digest_untouched(digest);
  failures += unit_test_report(piece->name, final_status == 1 && is_untouched != 0, "sha256_final() reports it, and writes nothing");
  failures += check_abc(piece->name, hasher, 0);
  sha256_destroy(hasher);
  return failures;
}

/**
 * Check that sha256_final_hex() writes no text after a refused piece, and that the next
 * message is right.
 *
 * @param const struct refused_piece *piece
 *   The piece.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_text_after_refusal(const struct refused_piece *piece) {
  struct sha256 *hasher = sha256_create();
  if (hasher == NULL) {
    return unit_test_report(piece->name, 0, "the test of the text has its hasher");
  }
  hasher->total_length = piece->earlier_length;
  int update_status = sha256_update(hasher, piece->data, piece->length);
  char hex[SHA256_HEX_SIZE] = "untouched";
  int final_status = sha256_final_hex(hasher, hex);
  int difference = strcmp(hex, "untouched");
  int is_reported = update_status == 1 && final_status == 1;
  int failures = unit_test_report(piece->name, is_reported != 0 && difference == 0, "sha256_final_hex() reports it, and writes nothing");

  int status = sha256_update(hasher, abc, sizeof(abc));
  status += sha256_final_hex(hasher, hex);
  difference = strcmp(hex, abc_hex);
  failures += unit_test_report(piece->name, status == 0 && difference == 0, "sha256_final_hex() gives the text of the next message");
  sha256_destroy(hasher);
  return failures;
}

/**
 * Check the end of the longest message: its last byte is taken, and then only a piece
 * without bytes.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_longest_message(void) {
  struct sha256 *hasher = sha256_create();
  if (hasher == NULL) {
    return unit_test_report("sha256_create()", 0, "it gives a hasher for the longest message");
  }
  hasher->total_length = LONGEST_LENGTH - 1;
  int status = sha256_update(hasher, abc, 1);
  int empty_status = sha256_update(hasher, abc, 0);
  uint8_t digest[SHA256_DIGEST_SIZE];
  int final_status = sha256_final(hasher, digest);
  sha256_destroy(hasher);
  int failures = unit_test_report("sha256_update()", status == 0 && empty_status == 0, "it takes the last byte of the longest message, and then a piece without bytes");
  failures += unit_test_report("sha256_final()", final_status == 0, "it finishes the longest message");
  return failures;
}

/**
 * Check the calls without a hasher, and sha256_final() without a place for the digest,
 * after which the message goes on.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_null(void) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  int status = sha256_update(NULL, abc, 1);
  int failures = unit_test_report("sha256_update()", status == 1, "it refuses to work without a hasher");
  status = sha256_final(NULL, digest);
  failures += unit_test_report("sha256_final()", status == 1, "it refuses to work without a hasher");
  sha256_destroy(NULL);

  struct sha256 *hasher = sha256_create();
  status = sha256_update(hasher, abc, 2);
  int final_status = sha256_final(hasher, NULL);
  failures += unit_test_report("sha256_final()", status == 0 && final_status == 1, "it refuses to work without a place for the digest");
  failures += check_abc("after sha256_final() without a place", hasher, 2);
  sha256_destroy(hasher);
  return failures;
}

/**
 * Check sha256_final_hex() without a hasher, and without a place for the text, after which
 * the message goes on.
 *
 * @return int
 *   The number of failed checks.
 */
static int check_null_text(void) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  int status = sha256_final_hex(NULL, hex);
  int difference = strcmp(hex, "untouched");
  int failures = unit_test_report("sha256_final_hex()", status == 1 && difference == 0, "it refuses to work without a hasher, and writes nothing");

  struct sha256 *hasher = sha256_create();
  status = sha256_update(hasher, abc, 2);
  int final_status = sha256_final_hex(hasher, NULL);
  failures += unit_test_report("sha256_final_hex()", status == 0 && final_status == 1, "it refuses to work without a place for the text");
  failures += check_abc("after sha256_final_hex() without a place", hasher, 2);
  sha256_destroy(hasher);
  return failures;
}

/** {@inheritdoc} */
int run_refusal_unit_tests(void) {
  int failures = 0;
  for (size_t i = 0; i < sizeof(refused_pieces) / sizeof(refused_pieces[0]); i++) {
    failures += check_refused_piece(&refused_pieces[i]);
    failures += check_text_after_refusal(&refused_pieces[i]);
  }
  failures += check_longest_message();
  failures += check_null();
  failures += check_null_text();
  return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
