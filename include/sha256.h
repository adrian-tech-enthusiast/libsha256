/**
 * @file sha256.h
 * @brief SHA-256, written from scratch to FIPS 180-4.
 *
 * SHA-256 hashes a message of up to 2^64 - 1 bits to a 32-byte digest. The
 * hasher streams: feed it the bytes of a file in chunks of any size, take the
 * 32-byte digest, and its 64-character lowercase hex string. The message
 * schedule, the rounds, the padding and the length field are FIPS 180-4's,
 * and the words are assembled byte by byte, big-endian, so the result does
 * not depend on the host's byte order.
 *
 * @see https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
 *   FIPS 180-4, Secure Hash Standard (SHS), NIST, 2015.
 */

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>
#include <stdint.h>

/**
 * The digest size in bytes: 256 bits (FIPS 180-4, figure 1).
 */
#define SHA256_DIGEST_SIZE 32

/**
 * The block size in bytes: 512 bits (FIPS 180-4, figure 1).
 */
#define SHA256_BLOCK_SIZE 64

/**
 * The number of state words: eight 32-bit words, 256 bits (FIPS 180-4, 5.3.3).
 */
#define SHA256_STATE_WORDS 8

/**
 * The hex string size in bytes: 64 hex characters plus the '\0'.
 */
#define SHA256_HEX_SIZE 65

/**
 * The SHA-256 hasher: its state, its block buffer and its running total.
 */
struct sha256 {
  /**
   * The chaining state: eight 32-bit words, the standard's hash value H;
   * they leave the hasher big-endian, as the digest is defined.
   *
   * @var uint32_t state[SHA256_STATE_WORDS].
   */
  uint32_t state[SHA256_STATE_WORDS];

  /**
   * The bytes of the block being built, not yet processed; always fewer
   * than SHA256_BLOCK_SIZE of them.
   *
   * @var uint8_t block[SHA256_BLOCK_SIZE].
   */
  uint8_t block[SHA256_BLOCK_SIZE];

  /**
   * The number of bytes held in block.
   *
   * @var size_t block_length.
   */
  size_t block_length;

  /**
   * The total number of bytes fed to the hasher so far; the padding
   * appends this, in bits, as a 64-bit big-endian integer.
   *
   * @var uint64_t total_length.
   */
  uint64_t total_length;
};

/**
 * Create a hasher in its initial state (FIPS 180-4, 5.3.3).
 *
 * Every field is set: the eight state words, an empty block and no bytes
 * yet.
 *
 * @return struct sha256*
 *   The new hasher, which sha256_destroy() frees. NULL when the memory is
 *   missing.
 */
struct sha256 *sha256_create(void);

/**
 * Free a hasher.
 *
 * @param struct sha256 *ctx
 *   The hasher to free; NULL does nothing.
 */
void sha256_destroy(struct sha256 *ctx);

/**
 * Feed the hasher the next bytes of the message.
 *
 * The bytes join the block being built; every full block is processed at
 * once (FIPS 180-4, 6.2.2), so the call order and the chunk sizes do not
 * matter: the same message gives the same digest, however it is split. A
 * zero-length update succeeds and changes nothing.
 *
 * The standard ends a message at 2^64 - 1 bits (FIPS 180-4, 1), so at 2^61 - 1
 * bytes. An update that would go over them gives an error and changes nothing.
 *
 * @param struct sha256 *ctx
 *   The hasher; NULL gives an error.
 * @param const uint8_t *data
 *   The bytes; NULL is allowed only when length is 0.
 * @param size_t length
 *   The number of bytes to feed.
 *
 * @return int
 *   0 on success; 1 on a NULL context, on NULL data with length > 0, or when
 *   the message would be too long.
 */
int sha256_update(struct sha256 *ctx, const uint8_t *data, size_t length);

/**
 * Finish the message: pad it, process the last block and write the digest.
 *
 * The padding and the 64-bit length field are FIPS 180-4's, 5.1.1. The digest
 * is the eight state words, big-endian (FIPS 180-4, 6.2.2). After the call
 * the context is back in its initial state, so the same hasher can hash
 * another message without being created again.
 *
 * @param struct sha256 *ctx
 *   The hasher; NULL gives an error.
 * @param uint8_t digest[SHA256_DIGEST_SIZE]
 *   Where the 32 digest bytes are written; NULL gives an error.
 *
 * @return int
 *   0 on success; 1 on a NULL context or a NULL digest.
 */
int sha256_final(struct sha256 *ctx, uint8_t digest[SHA256_DIGEST_SIZE]);

/**
 * Encode a digest as a hex string: 64 lowercase characters plus the '\0'.
 *
 * Lowercase is the convention of sha256sum and of the other standard tools.
 *
 * @param const uint8_t digest[SHA256_DIGEST_SIZE]
 *   The digest; NULL does nothing.
 * @param char hex[SHA256_HEX_SIZE]
 *   Where the string is written; it must hold SHA256_HEX_SIZE bytes; NULL
 *   does nothing.
 */
void sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex[SHA256_HEX_SIZE]);

#endif // SHA256_H
