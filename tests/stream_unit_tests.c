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
 * @file stream_unit_tests.c
 * @brief The unit tests of the digest of a stream.
 *
 * The digests that stand here as a text are those of NIST. The others are compared with the ones
 * that sha256_hash() gives for the same bytes.
 */

/**
 * Asks the system's headers for POSIX: C has no pipes.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <test.h>
#include "../include/sha256.h"
#include "stream_unit_tests.h"

/**
 * How many bytes the library reads at once.
 */
#define PIECE_SIZE 4096

/**
 * The bytes of the longest stream here: three pieces and some bytes. An empty pipe has room for
 * them.
 */
#define MOST_BYTES (3 * PIECE_SIZE + 17)

/**
 * What a digest holds before a call that must not write it.
 */
#define UNTOUCHED 0x77

/**
 * Room for the name of a check.
 */
#define NAME_SIZE 128

/**
 * A stream with a text, and its digest.
 */
struct text_case {

  /**
   * The text.
   *
   * @var const char *text.
   */
  const char *text;

  /**
   * How many of its bytes were read before.
   *
   * @var size_t start.
   */
  size_t start;

  /**
   * The digest of the others, as a text.
   *
   * @var const char *expected.
   */
  const char *expected;
};

/**
 * The examples of NIST and the message without bytes. A stream that was read in part gives the
 * digest of the rest.
 *
 * @see https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 */
static const struct text_case text_cases[] = {
  {.text = "abc", .start = 0, .expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
  {.text = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", .start = 0, .expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
  {.text = "", .start = 0, .expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
  {.text = "a line in front\nabc", .start = 16, .expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
  {.text = "abc", .start = 3, .expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
};

/**
 * The lengths of the other streams: each end of a piece, and several pieces.
 */
static const size_t lengths[] = {1, PIECE_SIZE - 1, PIECE_SIZE, PIECE_SIZE + 1, 3 * PIECE_SIZE, MOST_BYTES};

/**
 * Fill a message with bytes of every value, in an order that doesn't repeat with the pieces.
 *
 * @param uint8_t *message_out
 *   Receives MOST_BYTES bytes.
 */
static void write_message(uint8_t *message_out) {
  for (size_t i = 0; i < MOST_BYTES; i++) {
    message_out[i] = (uint8_t)((i * 7 + i / 251) % 256);
  }
}

/**
 * Make a file that has these bytes, and stands at one of them.
 *
 * @param const void *bytes
 *   The bytes.
 * @param size_t length
 *   Their number.
 * @param size_t start
 *   Where the stream stands.
 *
 * @return FILE*
 *   The file, which is gone when it is closed. NULL when it can't be made.
 */
static FILE* open_file_with(const void *bytes, size_t length, size_t start) {
  FILE *stream = tmpfile();
  if (stream == NULL) {
    return NULL;
  }
  size_t written_length = fwrite(bytes, 1, length, stream);
  int seek_status = fseek(stream, (long)start, SEEK_SET);
  if (written_length != length || seek_status != 0) {
    (void)fclose(stream); // It isn't used.
    return NULL;
  }
  return stream;
}

/**
 * Make a pipe that has these bytes in it.
 *
 * @param const void *bytes
 *   The bytes.
 * @param size_t length
 *   Their number.
 * @param int *writer_out
 *   Receives the end that writes, which the caller closes. It is only there with a stream.
 *
 * @return FILE*
 *   The end that reads. NULL when there is no pipe.
 */
static FILE* open_pipe_with(const void *bytes, size_t length, int *writer_out) {
  int ends[2];
  if (pipe(ends) != 0) {
    return NULL;
  }
  ssize_t written_length = write(ends[1], bytes, length);
  FILE *stream = (written_length == (ssize_t)length) ? fdopen(ends[0], "rb") : NULL;
  if (stream == NULL) {
    (void)close(ends[0]); // Neither end is used.
    (void)close(ends[1]);
    return NULL;
  }
  *writer_out = ends[1];
  return stream;
}

/**
 * Hash bytes that are in a file.
 *
 * @param const void *bytes
 *   The bytes.
 * @param size_t length
 *   Their number.
 * @param uint8_t *digest_out
 *   Receives the digest.
 *
 * @return enum sha256_status
 *   The answer, and SHA256_READ_FAILED when there is no file.
 */
static enum sha256_status hash_in_file(const void *bytes, size_t length, uint8_t *digest_out) {
  FILE *stream = open_file_with(bytes, length, 0);
  if (stream == NULL) {
    return SHA256_READ_FAILED;
  }
  enum sha256_status status = sha256_hash_stream(stream, digest_out, NULL);
  (void)fclose(stream); // It was only read since fseek().
  return status;
}

/**
 * Hash bytes that come out of a pipe.
 *
 * @param const void *bytes
 *   The bytes.
 * @param size_t length
 *   Their number.
 * @param uint8_t *digest_out
 *   Receives the digest.
 *
 * @return enum sha256_status
 *   The answer, and SHA256_READ_FAILED when there is no pipe.
 */
static enum sha256_status hash_in_pipe(const void *bytes, size_t length, uint8_t *digest_out) {
  int writer = -1;
  FILE *stream = open_pipe_with(bytes, length, &writer);
  if (stream == NULL) {
    return SHA256_READ_FAILED;
  }
  (void)close(writer); // So the pipe has an end.
  enum sha256_status status = sha256_hash_stream(stream, digest_out, NULL);
  (void)fclose(stream); // It was only read.
  return status;
}

/**
 * Check that a call was refused with a reason, and has left the digest alone.
 *
 * @param FILE *stream
 *   The stream, or NULL.
 * @param enum sha256_status expected
 *   Why it is refused.
 * @param int expected_error
 *   The system's number for the reason.
 * @param const char *name
 *   What is wrong with it.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_refusal(FILE *stream, enum sha256_status expected, int expected_error, const char *name) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  uint8_t untouched[SHA256_DIGEST_SIZE];
  memset(digest, UNTOUCHED, sizeof(digest));
  memset(untouched, UNTOUCHED, sizeof(untouched));
  int system_error = -1;
  enum sha256_status status = sha256_hash_stream(stream, digest, &system_error);
  int difference = memcmp(digest, untouched, sizeof(digest));
  size_t failures = unit_test_report(name, "it is refused, and nothing is written", status == expected && difference == 0);
  return failures + unit_test_report(name, "the system's number says why", system_error == expected_error);
}

/**
 * Check the digests of the texts. Afterwards the stream stands at its end.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_texts(void) {
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(text_cases) / sizeof(text_cases[0]); i++) {
    const struct text_case *test = &text_cases[i];
    size_t length = strlen(test->text);
    char name[NAME_SIZE];
    (void)snprintf(name, sizeof(name), "a stream of %zu bytes, from the byte %zu on", length, test->start); // It fits.
    FILE *stream = open_file_with(test->text, length, test->start);
    if (stream == NULL) {
      return failures + unit_test_report(name, "the test's own file", false);
    }
    uint8_t digest[SHA256_DIGEST_SIZE] = {0};
    char hex[SHA256_HEX_SIZE] = "";
    int system_error = -1;
    enum sha256_status status = sha256_hash_stream(stream, digest, &system_error);
    enum sha256_status hex_status = sha256_to_hex(digest, hex);
    bool is_read = status == SHA256_OK && hex_status == SHA256_OK && system_error == 0;
    long place = ftell(stream);
    failures += unit_test_text(name, hex, test->expected);
    failures += unit_test_report(name, "the stream stands at its end", is_read && place == (long)length);
    (void)fclose(stream); // It was only read since fseek().
  }
  return failures;
}

/**
 * Check the digests of the texts, written as a text by one call. The place for it is full of
 * another character before, so a zero byte that was there by chance can't pass.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_texts_in_one_call(void) {
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(text_cases) / sizeof(text_cases[0]); i++) {
    const struct text_case *test = &text_cases[i];
    size_t length = strlen(test->text);
    char name[NAME_SIZE];
    (void)snprintf(name, sizeof(name), "a stream of %zu bytes, from the byte %zu on", length, test->start); // It fits.
    FILE *stream = open_file_with(test->text, length, test->start);
    if (stream == NULL) {
      return failures + unit_test_report(name, "the test's own file", false);
    }
    char hex[SHA256_HEX_SIZE];
    memset(hex, 'x', sizeof(hex));
    int system_error = -1;
    enum sha256_status status = sha256_hash_stream_hex(stream, hex, &system_error);
    int difference = memcmp(hex, test->expected, sizeof(hex));
    bool is_right = status == SHA256_OK && system_error == 0 && difference == 0;
    failures += unit_test_report(name, "sha256_hash_stream_hex() writes the same digest", is_right);
    (void)fclose(stream); // It was only read since fseek().
  }
  return failures;
}

/**
 * Check the digest of the same bytes in a file, in a pipe and in memory, for each length.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_lengths(void) {
  static uint8_t message[MOST_BYTES];
  write_message(message);
  size_t failures = 0;
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
    char name[NAME_SIZE];
    (void)snprintf(name, sizeof(name), "a stream of %zu bytes", lengths[i]); // It fits.
    uint8_t expected[SHA256_DIGEST_SIZE] = {0};
    uint8_t file_digest[SHA256_DIGEST_SIZE] = {0};
    uint8_t pipe_digest[SHA256_DIGEST_SIZE] = {0};
    enum sha256_status status = sha256_hash(message, lengths[i], expected);
    enum sha256_status file_status = hash_in_file(message, lengths[i], file_digest);
    enum sha256_status pipe_status = hash_in_pipe(message, lengths[i], pipe_digest);
    int file_difference = memcmp(file_digest, expected, sizeof(expected));
    int pipe_difference = memcmp(pipe_digest, expected, sizeof(expected));
    failures += unit_test_report(name, "a file gives the digest of its bytes", status == SHA256_OK && file_status == SHA256_OK && file_difference == 0);
    failures += unit_test_report(name, "and so does a pipe", status == SHA256_OK && pipe_status == SHA256_OK && pipe_difference == 0);
  }
  return failures;
}

/**
 * Check a read that fails after more than one piece: a pipe that doesn't wait, and whose other end
 * is still open, has no end. The digest of the bytes so far would be that of another message.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_failure_in_the_middle(void) {
  static uint8_t message[MOST_BYTES];
  write_message(message);
  int writer = -1;
  FILE *stream = open_pipe_with(message, PIECE_SIZE + 100, &writer);
  if (stream == NULL) {
    return unit_test_report("a pipe without an end", "the test's own pipe", false);
  }
  int descriptor = fileno(stream);
  int flag_status = fcntl(descriptor, F_SETFL, O_NONBLOCK);
  size_t failures = unit_test_report("a pipe without an end", "it doesn't wait", flag_status == 0);
  failures += check_refusal(stream, SHA256_READ_FAILED, EAGAIN, "a read that fails after more than one piece");
  (void)fclose(stream); // It was only read.
  (void)close(writer); // Nothing is lost: nobody reads the rest.
  return failures;
}

/**
 * Check a file whose stream can't be read.
 *
 * @param const char *path
 *   Its path.
 * @param const char *mode
 *   How it is opened.
 * @param int expected_error
 *   The system's number for the reason.
 * @param const char *name
 *   What is wrong with it.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_refused_file(const char *path, const char *mode, int expected_error, const char *name) {
  FILE *stream = fopen(path, mode);
  if (stream == NULL) {
    return unit_test_report(name, "it can be opened", false);
  }
  size_t failures = check_refusal(stream, SHA256_READ_FAILED, expected_error, name);
  (void)fclose(stream); // Nothing was written into it.
  return failures;
}

/**
 * Check a stream that has failed before. Its next read would go well.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_earlier_failure(void) {
  static const char name[] = "a stream that has failed before";
  FILE *stream = fopen("/dev/null", "rb");
  if (stream == NULL) {
    return unit_test_report(name, "it can be opened", false);
  }
  int written = fputc('a', stream);
  size_t failures = unit_test_report(name, "nobody can write into it", written == EOF);
  failures += check_refusal(stream, SHA256_READ_FAILED, EIO, name);
  (void)fclose(stream); // Nothing was written into it.
  return failures;
}

/**
 * Check a call without a place for the digest: the stream stays where it is.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_missing_place(void) {
  FILE *stream = open_file_with("abc", 3, 1);
  if (stream == NULL) {
    return unit_test_report("no place for the digest", "the test's own file", false);
  }
  int system_error = -1;
  enum sha256_status status = sha256_hash_stream(stream, NULL, &system_error);
  long place = ftell(stream);
  (void)fclose(stream); // It was only read since fseek().
  return unit_test_report("no place for the digest", "it is refused, and nothing is read", status == SHA256_BAD_ARGUMENT && system_error == 0 && place == 1);
}

/**
 * Check that sha256_hash_stream_hex() refuses a stream with the reason of sha256_hash_stream(),
 * and leaves the text alone.
 *
 * @param FILE *stream
 *   The stream, or NULL.
 * @param enum sha256_status expected
 *   Why it is refused.
 * @param int expected_error
 *   The system's number for the reason.
 * @param const char *name
 *   What is wrong with it.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_refused_text(FILE *stream, enum sha256_status expected, int expected_error, const char *name) {
  char hex[SHA256_HEX_SIZE] = "untouched";
  int system_error = -1;
  enum sha256_status status = sha256_hash_stream_hex(stream, hex, &system_error);
  int difference = strcmp(hex, "untouched");
  return unit_test_report("sha256_hash_stream_hex()", name, status == expected && system_error == expected_error && difference == 0);
}

/**
 * Check that sha256_hash_stream_hex() refuses a folder.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_refused_folder(void) {
  FILE *stream = fopen(".", "rb");
  if (stream == NULL) {
    return unit_test_report("sha256_hash_stream_hex()", "a folder can be opened", false);
  }
  size_t failures = check_refused_text(stream, SHA256_READ_FAILED, EISDIR, "it refuses a folder, and writes nothing");
  (void)fclose(stream); // It was only read.
  return failures;
}

/**
 * Check a call without a place for the text: the stream stays where it is.
 *
 * @return size_t
 *   The number of failed checks.
 */
static size_t check_missing_place_for_text(void) {
  FILE *stream = open_file_with("abc", 3, 1);
  if (stream == NULL) {
    return unit_test_report("no place for the text", "the test's own file", false);
  }
  int system_error = -1;
  enum sha256_status status = sha256_hash_stream_hex(stream, NULL, &system_error);
  long place = ftell(stream);
  (void)fclose(stream); // It was only read since fseek().
  return unit_test_report("no place for the text", "it is refused, and nothing is read", status == SHA256_BAD_ARGUMENT && system_error == 0 && place == 1);
}

/**
 * Check a read that fails for a caller that has no use for the system's number.
 *
 * @return size_t
 *   0 when the check passed, otherwise 1.
 */
static size_t check_unused_number(void) {
  static const char name[] = "a folder, and no place for the system's number";
  FILE *stream = fopen(".", "rb");
  if (stream == NULL) {
    return unit_test_report(name, "it can be opened", false);
  }
  uint8_t digest[SHA256_DIGEST_SIZE];
  enum sha256_status status = sha256_hash_stream(stream, digest, NULL);
  (void)fclose(stream); // Nothing was written into it.
  return unit_test_report(name, "it is refused", status == SHA256_READ_FAILED);
}

/** {@inheritdoc} */
size_t run_stream_unit_tests(void) {
  size_t failures = check_texts();
  failures += check_texts_in_one_call();
  failures += check_lengths();
  failures += check_failure_in_the_middle();
  failures += check_refusal(NULL, SHA256_BAD_ARGUMENT, 0, "no stream");
  failures += check_refused_file(".", "rb", EISDIR, "a folder");
  failures += check_refused_file("/dev/null", "wb", EBADF, "a stream that is only open to write");
  failures += check_earlier_failure();
  failures += check_missing_place();
  failures += check_unused_number();
  failures += check_refused_text(NULL, SHA256_BAD_ARGUMENT, 0, "it refuses to work without a stream");
  failures += check_refused_folder();
  failures += check_missing_place_for_text();
  return failures;
}
