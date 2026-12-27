/**
 * @file hex.c
 * @brief Write a digest as a text.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../include/sha256.h"

/**
 * The digits of a digest's text, in lowercase as sha256sum writes them.
 */
static const char hex_digits[] = "0123456789abcdef";

/** {@inheritdoc} */
int sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE]) {
  if (digest == NULL || hex_out == NULL) {
    return 1;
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
  return 0;
}
