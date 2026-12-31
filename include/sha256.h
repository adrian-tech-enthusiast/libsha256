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
 * sha256_hash() gives the digest of a message that is in memory: 32 bytes. A hasher takes a
 * message in pieces of any size, such as the parts of a file. sha256_hash_stream() reads an open
 * file itself. The result doesn't depend on the byte order of the machine.
 *
 * The usual order of the calls for a hasher is sha256_create(), sha256_update() for each
 * piece, sha256_final() or sha256_final_hex(), and sha256_destroy(). After the digest, the
 * same hasher can take another message.
 *
 * @see https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
 *   FIPS 180-4, Secure Hash Standard (SHS), NIST, 2015.
 */

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/**
 * The size of a digest in bytes: 256 bits (FIPS 180-4, figure 1).
 */
#define SHA256_DIGEST_SIZE 32

/**
 * The size of a block in bytes: 512 bits (FIPS 180-4, figure 1).
 */
#define SHA256_BLOCK_SIZE 64

/**
 * The size of a digest's text in bytes: 64 digits and the zero byte at the end.
 */
#define SHA256_HEX_SIZE 65

/**
 * Give the digest of a message that is in memory, in one call and without a block of memory.
 *
 * @param const void *data
 *   The bytes of the message. NULL is allowed when the length is 0.
 * @param size_t length
 *   Their number, at most 2^61 - 1, as for sha256_update().
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest. sha256_to_hex() makes a text of them.
 *
 * @return int
 *   0 on success. 1 for a length without data, for a message that is too long, and without a
 *   place for the digest; nothing is written then.
 */
int sha256_hash(const void *data, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE]);

/**
 * Give the digest of a message that is in memory as a text: sha256_hash() and sha256_to_hex() in
 * one call, for a program that has no use for the 32 bytes.
 *
 * @param const void *data
 *   The bytes of the message. NULL is allowed when the length is 0.
 * @param size_t length
 *   Their number, at most 2^61 - 1, as for sha256_update().
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 *
 * @return int
 *   0 on success. 1 for a length without data, for a message that is too long, and without a
 *   place for the text; nothing is written then.
 */
int sha256_hash_hex(const void *data, size_t length, char hex_out[SHA256_HEX_SIZE]);

/**
 * Give the digest of the bytes from where a stream stands to its end, without a block of memory.
 *
 * It never goes back to the start. So a pipe and the standard input work too, and a program that
 * has read the first line of a file gets the digest of the rest. Afterwards the stream stands at
 * its end, and the caller closes it.
 *
 * A stream of which an earlier read failed is refused: nobody knows whether bytes are missing.
 *
 * @param FILE *stream
 *   The stream, open to read. On a system that changes the ends of lines, open it with "rb".
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest. sha256_to_hex() makes a text of them.
 *
 * @return int
 *   0 on success. Otherwise 1, and nothing is written. errno has the reason then: that of the read
 *   that failed, such as EISDIR for a folder, EIO when an earlier one had failed, EFBIG for more
 *   than 2^61 - 1 bytes, and EINVAL when one of the two is NULL.
 */
int sha256_hash_stream(FILE *stream, uint8_t digest_out[SHA256_DIGEST_SIZE]);

/**
 * Give the digest of the bytes from where a stream stands to its end as a text:
 * sha256_hash_stream() and sha256_to_hex() in one call.
 *
 * @param FILE *stream
 *   The stream, as sha256_hash_stream() takes it. Afterwards it stands at its end, and the caller
 *   closes it.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 *
 * @return int
 *   0 on success. Otherwise 1, and nothing is written. errno has the reason then, as
 *   sha256_hash_stream() gives it: EINVAL when one of the two is NULL, and then nothing is read.
 */
int sha256_hash_stream_hex(FILE *stream, char hex_out[SHA256_HEX_SIZE]);

/**
 * A hasher: the hash of the bytes so far, and those that don't fill a block yet.
 *
 * sha256_create() makes it, and sha256_destroy() frees it.
 */
struct sha256;

/**
 * Create a hasher, ready for the first message.
 *
 * @return struct sha256*
 *   The hasher, which sha256_destroy() frees. NULL when the memory is missing.
 */
struct sha256* sha256_create(void);

/**
 * Free a hasher.
 *
 * @param struct sha256 *hasher
 *   The hasher. NULL is allowed, and nothing happens then.
 */
void sha256_destroy(struct sha256 *hasher);

/**
 * Take the next piece of the message.
 *
 * The pieces may have any size: the same bytes in the same order give the same digest,
 * however they are split. A piece without bytes changes nothing.
 *
 * A piece can be refused, for the reasons below. The digest of the others would be that of
 * another message. So the hasher remembers a refusal: it refuses every further piece of this
 * message too, and sha256_final() gives no digest.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param const void *data
 *   The bytes. NULL is allowed when the length is 0.
 * @param size_t length
 *   The number of bytes. All pieces together have at most 2^61 - 1, because the standard
 *   ends a message at 2^64 - 1 bits (FIPS 180-4, 1).
 *
 * @return int
 *   0 on success. 1 without a hasher, for a length without data, for a message that would
 *   be too long, and after a refused piece.
 */
int sha256_update(struct sha256 *hasher, const void *data, size_t length);

/**
 * Finish the message and write its digest.
 *
 * Afterwards the hasher is ready for another message. So a second call right behind the
 * first one gives the digest of the message without bytes.
 *
 * When a piece of the message was refused, there is no digest: the call returns 1 and
 * writes nothing. The hasher is ready for another message then, too.
 *
 * @param struct sha256 *hasher
 *   The hasher.
 * @param uint8_t digest_out[SHA256_DIGEST_SIZE]
 *   Receives the 32 bytes of the digest.
 *
 * @return int
 *   0 on success. 1 when a piece was refused. 1 also when one of the two is NULL; the
 *   message stays then, and the call can be made again.
 */
int sha256_final(struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE]);

/**
 * Write a digest as a text: 64 digits, in lowercase as sha256sum prints them.
 *
 * @param const uint8_t digest[SHA256_DIGEST_SIZE]
 *   The digest.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the text and its zero byte. It may overlap the digest, which is read first.
 *
 * @return int
 *   0 on success. 1 when one of the two is NULL; nothing is written then.
 */
int sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE]);

/**
 * Read a digest that stands as a text at the beginning of another text, such as most lines
 * that sha256sum writes: the digest, two characters, and the name of a file.
 *
 * Two kinds of its lines begin with something else, and are refused: with a backslash, which
 * stands before the digest when the name has a backslash or a line break in it, and with
 * "SHA256 (", when it was called with --tag.
 *
 * It takes only what sha256_to_hex() writes: 64 digits in lowercase. So one digest has one
 * text, and two of them can be compared as texts. A 65th hexadecimal digit, in lowercase or
 * in uppercase, is refused: then it is the beginning of something longer, such as a SHA-512.
 *
 * What follows the digits is for the caller to look at. When the digest has to be the whole
 * text, the rest has to be empty.
 *
 * @param const char *text
 *   The text, with its zero byte at the end.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte. It must not overlap the text.
 * @param const char **rest_out
 *   Receives the place in the text behind the digits.
 *
 * @return int
 *   0 on success. 1 when the text begins with something else, or when one of the three is
 *   NULL; nothing is written then.
 */
int sha256_read_hex(const char *text, char hex_out[SHA256_HEX_SIZE], const char **rest_out);

/**
 * Finish the message and write its digest as a text: sha256_final() and sha256_to_hex() in
 * one call, for a program that has no use for the 32 bytes.
 *
 * @param struct sha256 *hasher
 *   The hasher. Afterwards it is as sha256_final() leaves it: ready for another message.
 * @param char hex_out[SHA256_HEX_SIZE]
 *   Receives the 64 digits and their zero byte.
 *
 * @return int
 *   0 on success. 1 when a piece was refused. 1 also when one of the two is NULL; the
 *   message stays then, and the call can be made again. After each 1, nothing is written.
 */
int sha256_final_hex(struct sha256 *hasher, char hex_out[SHA256_HEX_SIZE]);

#endif // SHA256_H
