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
 * @file sha256.h
 * @brief SHA-256, written from scratch to FIPS 180-4.
 *
 * Most programs need one call: sha256_hash_hex() gives the digest of a message in memory as a
 * text, and sha256_hash_stream_hex() that of an open file. The functions without hex in their
 * names give the 32 bytes of the digest. No call asks for memory, and the result doesn't depend
 * on the byte order of the machine.
 *
 * For data that comes in pieces, such as a download, there is a hasher at the end of this file:
 * sha256_start(), sha256_update() for each piece, and sha256_final_hex().
 *
 * The library keeps nothing between two calls, so several threads can use it at the same time, each
 * with a hasher of its own.
 *
 * @see https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
 *   FIPS 180-4, Secure Hash Standard (SHS), NIST, 2015.
 */

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "sha256_status_codes.h"

/**
 * The size of a digest in bytes: 256 bits (FIPS 180-4, figure 1).
 */
#define SHA256_DIGEST_SIZE 32

/**
 * The size of a digest's text in bytes: 64 digits and the zero byte at the end.
 */
#define SHA256_HEX_SIZE 65

/**
 * Give the digest of a message in memory as a text: 64 digits, in lowercase as sha256sum prints
 * them.
 *
 * @param const void *data
 *   The bytes of the message. It may be NULL when the length is 0.
 * @param size_t length
 *   How many there are.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT or SHA256_TOO_LARGE.
 */
enum sha256_status sha256_hash_hex(const void *data, size_t length, char hex_out[SHA256_HEX_SIZE]);

/**
 * Give the digest of a message in memory as its 32 bytes.
 *
 * @param const void *data
 *   The bytes of the message. It may be NULL when the length is 0.
 * @param size_t length
 *   How many there are.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT or SHA256_TOO_LARGE.
 */
enum sha256_status sha256_hash(const void *data, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE]);

/**
 * Give the digest of the bytes from where a stream stands to its end, as a text.
 *
 * It never goes back to the start. So a pipe and the standard input work too, and a program that
 * has read the first line of a file gets the digest of the rest. Afterwards the stream stands at
 * its end, and the caller closes it.
 *
 * A stream of which an earlier read failed is refused: nobody knows whether bytes are missing.
 *
 * @param FILE *stream
 *   The stream, open to read. On a system that changes the ends of lines, open it with "rb".
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 * @param int *system_error_out
 *   Receives the system's number for the reason, for strerror(): that of the read that failed, such
 *   as EISDIR for a folder, and EIO when an earlier one had failed. It is 0 after every answer but
 *   SHA256_READ_FAILED. It may be NULL.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT, SHA256_TOO_LARGE or SHA256_READ_FAILED. After
 *   SHA256_BAD_ARGUMENT, nothing is read.
 */
enum sha256_status sha256_hash_stream_hex(FILE *stream, char hex_out[SHA256_HEX_SIZE], int *system_error_out);

/**
 * Give the digest of the bytes from where a stream stands to its end, as its 32 bytes.
 *
 * @param FILE *stream
 *   The stream, as sha256_hash_stream_hex() takes it.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest.
 * @param int *system_error_out
 *   Receives the system's number for the reason, as sha256_hash_stream_hex() gives it, or NULL.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT, SHA256_TOO_LARGE or SHA256_READ_FAILED. After
 *   SHA256_BAD_ARGUMENT, nothing is read.
 */
enum sha256_status sha256_hash_stream(FILE *stream, uint8_t digest_out[SHA256_DIGEST_SIZE], int *system_error_out);

/**
 * Write the 32 bytes of a digest as a text: 64 digits in lowercase.
 *
 * @param const uint8_t digest[SHA256_DIGEST_SIZE]
 *   The digest.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte. It may overlap the digest, which is read first.
 *
 * @return enum sha256_status
 *   SHA256_OK or SHA256_BAD_ARGUMENT.
 */
enum sha256_status sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE]);

/**
 * Read a text that is a digest and nothing else.
 *
 * It takes only what sha256_to_hex() writes: 64 digits in lowercase. So one digest has one text,
 * and two of them can be compared as texts.
 *
 * @param const char *text
 *   The text, with its zero byte at the end.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte. It must not overlap the text.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT, or SHA256_WRONG_FORM when the text is something else or
 *   something stands behind the digits.
 */
enum sha256_status sha256_read_whole_hex(const char *text, char hex_out[SHA256_HEX_SIZE]);

/**
 * Read a digest at the beginning of a longer text, such as most lines that sha256sum writes: the
 * digest, two characters, and the name of a file. When the text should be a digest and nothing
 * else, sha256_read_whole_hex() looks at the rest too.
 *
 * Two kinds of lines of sha256sum begin with something else, and are refused: with a backslash,
 * which stands before the digest when the name has a backslash or a line break in it, and with
 * "SHA256 (", when it was called with --tag.
 *
 * A 65th hexadecimal digit, in lowercase or in uppercase, is refused: then it is the beginning of
 * something longer, such as a SHA-512.
 *
 * @param const char *text
 *   The text, with its zero byte at the end.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte. It must not overlap the text.
 * @param const char **rest_out
 *   Receives the place in the text behind the digits, for the caller to look at, or NULL after a
 *   refusal.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT, or SHA256_WRONG_FORM when the text begins with something else.
 */
enum sha256_status sha256_read_hex(const char *text, char hex_out[SHA256_HEX_SIZE], const char **rest_out);

/**
 * The size of a block in bytes: 512 bits (FIPS 180-4, figure 1).
 */
#define SHA256_BLOCK_SIZE 64

/**
 * The number of words of 32 bits in the hash value (FIPS 180-4, 5.3.3).
 */
#define SHA256_WORD_COUNT 8

/**
 * A hasher in the middle of a message. sha256_start() makes one, and nothing has to be freed.
 *
 * Only the functions below read or change its fields. A hasher of zeros is ready for a message
 * too. A copy of a hasher goes on by itself, from the same place in the message.
 */
struct sha256 {

  /**
   * The hash value after the last full block, which the standard calls H (6.2.2). It gets its first
   * words with the first bytes of a message.
   *
   * @var uint32_t hash_value[SHA256_WORD_COUNT].
   */
  uint32_t hash_value[SHA256_WORD_COUNT];

  /**
   * The bytes that don't fill a block yet.
   *
   * @var uint8_t block[SHA256_BLOCK_SIZE].
   */
  uint8_t block[SHA256_BLOCK_SIZE];

  /**
   * How many of these bytes there are, below SHA256_BLOCK_SIZE between two calls.
   *
   * @var size_t block_length.
   */
  size_t block_length;

  /**
   * The number of bytes of the message so far.
   *
   * @var uint64_t total_length.
   */
  uint64_t total_length;

  /**
   * SHA256_OK, or why a piece of the message was refused.
   *
   * @var enum sha256_status status.
   */
  enum sha256_status status;
};

/**
 * Start a hasher, ready for the first piece of a message.
 *
 * @return struct sha256
 *   The hasher.
 */
struct sha256 sha256_start(void);

/**
 * Take the next piece of the message.
 *
 * The pieces may have any size: the same bytes in the same order give the same digest, however
 * they are split. A piece without bytes changes nothing.
 *
 * After a refused piece, the digest of the others would be that of another message. So the hasher
 * remembers the first refusal: every further piece of this message and the call for its digest
 * have the same answer, and a caller can look at that last one alone.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const void *data
 *   The bytes. It may be NULL when the length is 0.
 * @param size_t length
 *   How many there are. All pieces together have at most 2^61 - 1.
 *
 * @return enum sha256_status
 *   SHA256_OK, SHA256_BAD_ARGUMENT or SHA256_TOO_LARGE.
 */
enum sha256_status sha256_update(struct sha256 *hasher, const void *data, size_t length);

/**
 * Finish the message and give its digest as a text.
 *
 * Afterwards the hasher is ready for another message, also when a piece of this one was refused.
 * So a second call right behind the first one gives the digest of the message without bytes.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 *
 * @return enum sha256_status
 *   SHA256_OK, or the answer for the piece that was refused. SHA256_BAD_ARGUMENT also when one of
 *   the two is NULL; the message stays then, and the call can be made again.
 */
enum sha256_status sha256_final_hex(struct sha256 *hasher, char hex_out[SHA256_HEX_SIZE]);

/**
 * Finish the message and give its digest as its 32 bytes.
 *
 * @param struct sha256 *hasher
 *   The hasher. Afterwards it is as sha256_final_hex() leaves it.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest.
 *
 * @return enum sha256_status
 *   The answers of sha256_final_hex().
 */
enum sha256_status sha256_final(struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]);

#endif // SHA256_H
