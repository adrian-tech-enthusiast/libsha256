/**
 * @file sha256_unit_tests.c
 * @brief The unit tests of the library.
 *
 * They check the hasher against FIPS 180-4 and NIST's example values: the known
 * answers, the boundary lengths around the padding's and the block's edges, the
 * chunked path a file read takes, the reset after final, the initial state, and
 * the NULL and degenerate cases.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <allocator.h>
#include <test.h>
#include "../include/sha256.h"
#include "sha256_unit_tests.h"

/**
 * The size of the boundary check's message buffer: one past a full block,
 * the longest boundary length in the table below.
 */
#define TEST_MESSAGE_SIZE (SHA256_BLOCK_SIZE + 1)

/**
 * Room for the name of a message, with a number of up to 20 digits.
 */
#define CASE_NAME_SIZE 80

/**
 * The chunked-equivalence message: 200 bytes, so the chunk sizes below
 * (including 100) split it more than once.
 */
#define CHUNK_MESSAGE_SIZE 200

/**
 * The 1,000,000-'a' vector: the classic NIST test, and the path a big file
 * takes through the hasher.
 */
#define LONG_MESSAGE_LENGTH 1000000
#define LONG_CHUNK_SIZE 4096

/**
 * The digest of "abc" (NIST's first example value), as the lowercase hex
 * string; the table and the zero-length check share it.
 */
static const char abc_hex[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/**
 * The published digest of 1,000,000 'a' bytes (NIST's vector), as the
 * lowercase hex string.
 */
static const char long_message_hex[] = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

/**
 * A known-answer row: the message, its expected digest as the lowercase hex
 * string the module prints, and the case's name.
 */
struct known_answer {
  /**
   * The text to hash.
   *
   * @var const char *message.
   */
  const char *message;

  /**
   * Its digest, as 64 lowercase hexadecimal digits.
   *
   * @var const char *expected_hex.
   */
  const char *expected_hex;

  /**
   * The case's name, for the test's output.
   *
   * @var const char *case_name.
   */
  const char *case_name;
};

/**
 * The known answers: "abc" and the 56-byte message are NIST's two example values
 * for SHA-256. All three digests were checked with coreutils' sha256sum and
 * Python's hashlib, which agree.
 *
 * @see https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
 */
static const struct known_answer known_answers[] = {
  {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "the empty message"},
  {"abc", abc_hex, "the first NIST example"},
  {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "the second NIST example, 56 bytes"},
};

/**
 * A boundary-length row: the message is length many 'a' bytes, and the
 * expected digest is the lowercase hex string both sha256sum and hashlib
 * print. The lengths are the edges the padding and the block turn on: 55 is
 * the last length whose padding fits in one block, 56 is the padding's edge,
 * 63, 64 (exactly one full block) and 65 (one past full) are the block's
 * edges, and 1 is the one-byte message.
 */
struct boundary_answer {
  /**
   * The number of 'a' bytes in the message.
   *
   * @var size_t length.
   */
  size_t length;

  /**
   * Its digest, as 64 lowercase hexadecimal digits.
   *
   * @var const char *expected_hex.
   */
  const char *expected_hex;
};

/**
 * The boundary lengths.
 */
static const struct boundary_answer boundary_answers[] = {
  {1, "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"},
  {55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
  {56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
  {63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"},
  {64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
  {65, "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"},
};

/**
 * The chunk sizes the equivalence check feeds: one byte, seven, a full
 * block, and more than a block.
 */
static const size_t chunk_sizes[] = {1, 7, 64, 100};

/**
 * The counts of the tables above.
 */
static const size_t known_answer_count = sizeof(known_answers) / sizeof(known_answers[0]);
static const size_t boundary_answer_count = sizeof(boundary_answers) / sizeof(boundary_answers[0]);
static const size_t chunk_size_count = sizeof(chunk_sizes) / sizeof(chunk_sizes[0]);

/**
 * Hash the message with one update call and encode the digest as hex: the
 * whole known-answer path in one call.
 *
 * @param const uint8_t *message
 *   The message's bytes.
 * @param size_t length
 *   The number of bytes.
 * @param char hex[SHA256_HEX_SIZE]
 *   Where the SHA256_HEX_SIZE-byte hex string is written.
 *
 * @return int
 *   0 when the hash succeeded, otherwise 1.
 */
static int hash_message_hex(const uint8_t *message, size_t length, char hex[SHA256_HEX_SIZE]) {
  // The hasher and the digest's bytes.
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return 1;
  }
  uint8_t digest[SHA256_DIGEST_SIZE];

  // One update for the whole message, then final, then the hex string.
  int update_status = sha256_update(ctx, message, length);
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if ((update_status != 0) || (final_status != 0)) {
    return 1;
  }
  sha256_to_hex(digest, hex);
  return 0;
}

/**
 * Hash the message chunk by chunk and encode the digest as hex: the path a
 * file read takes, where the chunks are the read sizes.
 *
 * @param const uint8_t *message
 *   The message's bytes.
 * @param size_t length
 *   The number of bytes.
 * @param size_t chunk
 *   The largest number of bytes one update takes.
 * @param char hex[SHA256_HEX_SIZE]
 *   Where the SHA256_HEX_SIZE-byte hex string is written.
 *
 * @return int
 *   0 when the hash succeeded, otherwise 1.
 */
static int hash_chunked_hex(const uint8_t *message, size_t length, size_t chunk, char hex[SHA256_HEX_SIZE]) {
  // The hasher and the digest's bytes.
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return 1;
  }
  uint8_t digest[SHA256_DIGEST_SIZE];

  // Feed the message in chunks of at most chunk bytes.
  int failed = 0;
  for (size_t offset = 0; offset < length; offset += chunk) {
    size_t step = length - offset;
    if (step > chunk) {
      step = chunk;
    }
    int update_status = sha256_update(ctx, &message[offset], step);
    if (update_status != 0) {
      failed = 1;
      break;
    }
  }

  // Finish, free the hasher, and encode.
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if ((failed != 0) || (final_status != 0)) {
    return 1;
  }
  sha256_to_hex(digest, hex);
  return 0;
}

/**
 * Room for the name of a check: its text and two digests.
 */
#define REPORT_NAME_SIZE 256

/**
 * Check the digest of a message, as a text. A failure says which one came.
 *
 * @param const char *subject
 *   The function that is tested.
 * @param const char *case_name
 *   The message.
 * @param int hash_status
 *   0 when there is a digest; otherwise a step on the way to it failed.
 * @param const char *hex
 *   The digest.
 * @param const char *expected_hex
 *   The digest that is expected.
 *
 * @return int
 *   0 when the two are the same, otherwise 1.
 */
static int check_digest(const char *subject, const char *case_name, int hash_status, const char *hex, const char *expected_hex) {
  char name[REPORT_NAME_SIZE];
  if (hash_status != 0) {
    snprintf(name, sizeof(name), "%s (create, update or final failed)", case_name);
    return unit_test_report(subject, 0, name);
  }
  if (strcmp(hex, expected_hex) != 0) {
    snprintf(name, sizeof(name), "%s (expected %s, got %s)", case_name, expected_hex, hex);
    return unit_test_report(subject, 0, name);
  }
  return unit_test_report(subject, 1, case_name);
}

/**
 * Check the known answers: each message's digest must match its published
 * hex string exactly.
 *
 * Prints one line per row.
 *
 * @return int
 *   The number of checks that failed.
 */
static int check_known_answers(void) {
  int failures = 0;
  for (size_t i = 0; i < known_answer_count; i++) {
    const char *message = known_answers[i].message;
    size_t length = strlen(message);

    // The digest as hex, through the whole path.
    char hex[SHA256_HEX_SIZE] = "";
    int hash_status = hash_message_hex((const uint8_t *)message, length, hex);
    failures += check_digest("sha256_final()", known_answers[i].case_name, hash_status, hex, known_answers[i].expected_hex);
  }
  return failures;
}

/**
 * Check the boundary lengths: 'a' repeated length times, around the
 * padding's edges (55, 56) and the block's edges (63, 64, 65).
 *
 * Prints one line per row.
 *
 * @return int
 *   The number of checks that failed.
 */
static int check_boundary_lengths(void) {
  int failures = 0;

  // The message buffer: 'a' bytes, filled per row.
  uint8_t message[TEST_MESSAGE_SIZE];

  for (size_t i = 0; i < boundary_answer_count; i++) {
    size_t length = boundary_answers[i].length;

    // Fill the message with 'a'.
    for (size_t j = 0; j < length; j++) {
      message[j] = 'a';
    }

    // The digest as hex, through the whole path.
    char hex[SHA256_HEX_SIZE] = "";
    int hash_status = hash_message_hex(message, length, hex);
    char case_name[CASE_NAME_SIZE];
    snprintf(case_name, sizeof(case_name), "the %zu-byte message", length);
    failures += check_digest("sha256_final()", case_name, hash_status, hex, boundary_answers[i].expected_hex);
  }
  return failures;
}

/**
 * Check the create: every field starts at its initial value (FIPS 180-4,
 * 5.3.3), so nothing reads uninitialized memory.
 *
 * Prints one line.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_initial_state(void) {
  // The eight initial hash values (FIPS 180-4, 5.3.3), restated here as the
  // test's own reference.
  static const uint32_t expected_state[SHA256_STATE_WORDS] = {
    UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85), UINT32_C(0x3c6ef372),
    UINT32_C(0xa54ff53a), UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
    UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19),
  };

  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return unit_test_report("sha256_create()", 0, "a hasher could not be created");
  }

  // The state words and the empty block, the zero total.
  int state_ok = 1;
  for (size_t i = 0; i < SHA256_STATE_WORDS; i++) {
    if (ctx->state[i] != expected_state[i]) {
      state_ok = 0;
    }
  }
  int is_right = (state_ok == 1) && (ctx->block_length == 0) && (ctx->total_length == 0);
  sha256_destroy(ctx);
  return unit_test_report("sha256_create()", is_right, "it fills every field");
}

/**
 * Check the chunked path: the same message fed in chunks of several sizes
 * gives the same digest as the whole message in one call, as the docs
 * promise.
 *
 * Prints one line per chunk size.
 *
 * @return int
 *   The number of checks that failed.
 */
static int check_chunked_update(void) {
  int failures = 0;

  // The message: 'a' to 'z' cycling, so no chunk is all one byte.
  uint8_t message[CHUNK_MESSAGE_SIZE];
  for (size_t j = 0; j < CHUNK_MESSAGE_SIZE; j++) {
    message[j] = (uint8_t)('a' + (j % 26));
  }

  // The reference digest: the whole message in one update.
  char reference_hex[SHA256_HEX_SIZE];
  int reference_status = hash_message_hex(message, CHUNK_MESSAGE_SIZE, reference_hex);
  if (reference_status != 0) {
    return unit_test_report("sha256_update()", 0, "the whole message in one call has no digest");
  }

  // Every chunk size must give the same digest.
  for (size_t i = 0; i < chunk_size_count; i++) {
    size_t chunk = chunk_sizes[i];

    char hex[SHA256_HEX_SIZE] = "";
    int hash_status = hash_chunked_hex(message, CHUNK_MESSAGE_SIZE, chunk, hex);
    char case_name[CASE_NAME_SIZE];
    snprintf(case_name, sizeof(case_name), "%zu-byte chunks give the digest of the whole message", chunk);
    failures += check_digest("sha256_update()", case_name, hash_status, hex, reference_hex);
  }
  return failures;
}

/**
 * Check the 1,000,000-'a' vector, fed in 4096-byte chunks: the classic NIST
 * test, through the path a big file takes.
 *
 * Prints one line.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_long_message(void) {
  // The message: LONG_MESSAGE_LENGTH 'a' bytes.
  uint8_t *message = allocator_allocate(LONG_MESSAGE_LENGTH, sizeof(uint8_t));
  if (message == NULL) {
    return unit_test_report("allocator_allocate()", 0, "there is no memory for the long message");
  }
  for (size_t j = 0; j < LONG_MESSAGE_LENGTH; j++) {
    message[j] = 'a';
  }

  // The digest, fed in chunks: it must match the published vector.
  char hex[SHA256_HEX_SIZE] = "";
  int hash_status = hash_chunked_hex(message, LONG_MESSAGE_LENGTH, LONG_CHUNK_SIZE, hex);
  allocator_free(message);
  return check_digest("sha256_update()", "the 1,000,000-'a' message", hash_status, hex, long_message_hex);
}

/**
 * Whether an update or a final failed, across the reset check's two rounds:
 * the four statuses, one per step.
 *
 * @param int first_update
 *   The status of the first round's update.
 * @param int first_final
 *   The status of the first round's final.
 * @param int second_update
 *   The status of the second round's update.
 * @param int second_final
 *   The status of the second round's final.
 *
 * @return int
 *   1 when any status is non-zero, otherwise 0.
 */
static int update_or_final_failed(int first_update, int first_final, int second_update, int second_final) {
  if ((first_update != 0) || (first_final != 0) || (second_update != 0) || (second_final != 0)) {
    return 1;
  }
  return 0;
}

/**
 * Check the reset: after sha256_final the context is back in its initial
 * state, so the same hasher gives the same digest for the same message
 * twice, without being created again.
 *
 * Prints one line.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_final_resets(void) {
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return unit_test_report("sha256_final()", 0, "a hasher could not be created");
  }
  uint8_t first_digest[SHA256_DIGEST_SIZE];
  uint8_t second_digest[SHA256_DIGEST_SIZE];

  // The same message through the one hasher, twice.
  int first_update = sha256_update(ctx, (const uint8_t *) "abc", 3);
  int first_final = sha256_final(ctx, first_digest);
  int second_update = sha256_update(ctx, (const uint8_t *) "abc", 3);
  int second_final = sha256_final(ctx, second_digest);

  // Free the hasher: the checks below read only the digests.
  sha256_destroy(ctx);

  if (update_or_final_failed(first_update, first_final, second_update, second_final) == 1) {
    return unit_test_report("sha256_final()", 0, "an update or a final of the reset failed");
  }

  // The two digests must be equal.
  int difference = memcmp(first_digest, second_digest, SHA256_DIGEST_SIZE);
  return unit_test_report("sha256_final()", difference == 0, "the hasher gives the same digest twice");
}

/**
 * Whether the NULL cases all gave an error: the four statuses of the calls
 * on a NULL context, NULL data and a NULL digest.
 *
 * @param int null_context_update
 *   The status of the update on a NULL context.
 * @param int null_data_update
 *   The status of the update with NULL data and bytes.
 * @param int null_context_final
 *   The status of the final on a NULL context.
 * @param int null_digest_final
 *   The status of the final with a NULL digest.
 *
 * @return int
 *   1 when every status is 1, otherwise 0.
 */
static int null_cases_gave_an_error(int null_context_update, int null_data_update, int null_context_final, int null_digest_final) {
  if ((null_context_update == 1) && (null_data_update == 1) && (null_context_final == 1) && (null_digest_final == 1)) {
    return 1;
  }
  return 0;
}

/**
 * Check the NULL and degenerate cases: update and final report the error on
 * a NULL context, NULL data with bytes or a NULL digest; destroy and to_hex
 * do nothing on NULL; and a zero-length update succeeds and changes nothing.
 *
 * Prints one line per case.
 *
 * @return int
 *   The number of checks that failed.
 */
static int check_null(void) {
  int failures = 0;

  // The hasher for the cases that need one.
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return unit_test_report("sha256_create()", 0, "a hasher for the NULL cases could not be created");
  }
  uint8_t digest[SHA256_DIGEST_SIZE];
  char hex[SHA256_HEX_SIZE];

  // The errors: a NULL context, NULL data with bytes, a NULL digest.
  int null_context_update = sha256_update(NULL, (const uint8_t *) "abc", 3);
  int null_data_update = sha256_update(ctx, NULL, 3);
  int null_context_final = sha256_final(NULL, digest);
  int null_digest_final = sha256_final(ctx, NULL);

  // The no-ops: destroy and to_hex do nothing on NULL.
  sha256_destroy(NULL);
  sha256_to_hex(NULL, hex);
  sha256_to_hex(digest, NULL);

  int all_refused = null_cases_gave_an_error(null_context_update, null_data_update, null_context_final, null_digest_final);
  failures += unit_test_report("sha256_update() and sha256_final()", all_refused, "a NULL hasher, NULL data and a NULL digest give an error");

  // A zero-length update succeeds and changes nothing: "abc" fed after it
  // still gives the known digest, through this very hasher.
  int empty_update = sha256_update(ctx, NULL, 0);
  int abc_update = sha256_update(ctx, (const uint8_t *) "abc", 3);
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if ((empty_update != 0) || (abc_update != 0) || (final_status != 0)) {
    failures += unit_test_report("sha256_update()", 0, "a step after the update without bytes failed");
    return failures;
  }
  sha256_to_hex(digest, hex);
  int difference = strcmp(hex, abc_hex);
  failures += unit_test_report("sha256_update()", difference == 0, "an update without bytes changes nothing");
  return failures;
}

/**
 * Check the longest message: 2^64 - 1 bits (FIPS 180-4, 1), so 2^61 - 1 whole
 * bytes. Nobody can feed that many, so the check sets the hasher's total to one
 * byte below the limit.
 *
 * An update that goes over the limit must give an error and change nothing; the
 * last byte before it must still fit.
 *
 * @return int
 *   The number of checks that failed.
 */
static int check_longest_message(void) {
  const uint64_t longest_length = UINT64_MAX / 8;
  const uint8_t bytes[] = {'a', 'b'};
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return unit_test_report("sha256_create()", 0, "a hasher for the longest message could not be created");
  }
  ctx->total_length = longest_length - 1;

  // Two bytes are one too many: nothing may be taken.
  int two_bytes = sha256_update(ctx, bytes, 2);
  int unchanged = ((ctx->total_length == longest_length - 1) && (ctx->block_length == 0));

  // One byte fits, and then only an update without bytes.
  int last_byte = sha256_update(ctx, bytes, 1);
  int one_more = sha256_update(ctx, bytes, 1);
  int no_byte = sha256_update(ctx, bytes, 0);
  int full = ((ctx->total_length == longest_length) && (ctx->block_length == 1));
  sha256_destroy(ctx);

  int failures = 0;
  failures += unit_test_report("sha256_update()", (two_bytes == 1) && (unchanged != 0), "a second byte after 2^64 - 1 bits is refused with the first one, and nothing changes");
  failures += unit_test_report("sha256_update()", (last_byte == 0) && (no_byte == 0), "the last byte of the longest message fits, and then an update without bytes");
  failures += unit_test_report("sha256_update()", (one_more == 1) && (full != 0), "a byte after the longest message is refused, and nothing changes");
  return failures;
}

/**
 * Check the length in the last block: all 64 bits of it (FIPS 180-4, 5.1.1).
 *
 * A message that needs the upper 32 bits has 512 MiB or more. So the check sets the
 * hasher's total by hand, to whole blocks, as if they had been hashed without a
 * change of the state. The expected digest comes from a program of its own, written
 * from the standard.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_length_of_a_long_message(void) {
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    return unit_test_report("sha256_create()", 0, "a hasher for the long message could not be created");
  }
  ctx->total_length = UINT64_C(0x0123456789abcdc0);
  uint8_t digest[SHA256_DIGEST_SIZE];
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if (final_status != 0) {
    return unit_test_report("sha256_final()", 0, "the long message gave an error");
  }
  char hex[SHA256_HEX_SIZE];
  sha256_to_hex(digest, hex);
  int difference = strcmp(hex, "14e29f5f71049569fe4c2dfbbd0aa6d24571afff9d5533b9781eebad8b9c114f");
  return unit_test_report("sha256_final()", difference == 0, "each of the 64 bits of the length is hashed");
}

/**
 * Check the text of a digest, and the zero byte at its end.
 *
 * The place for the text is full of another character before, so a zero byte that was
 * there by chance can't pass.
 *
 * @return int
 *   0 when the check passed, otherwise 1.
 */
static int check_hex_text(void) {
  uint8_t digest[SHA256_DIGEST_SIZE];
  for (size_t i = 0; i < SHA256_DIGEST_SIZE; i++) {
    digest[i] = (uint8_t)(8 * i + 7);
  }
  const char expected[SHA256_HEX_SIZE] = "070f171f272f373f474f575f676f777f878f979fa7afb7bfc7cfd7dfe7eff7ff";
  char hex[SHA256_HEX_SIZE];
  memset(hex, 'x', sizeof(hex));
  sha256_to_hex(digest, hex);
  int difference = memcmp(hex, expected, sizeof(expected));
  return unit_test_report("sha256_to_hex()", difference == 0, "64 digits and a zero byte");
}

/** {@inheritdoc} */
int run_sha256_unit_tests(void) {
  int failures = 0;

  // The known answers, and the boundary lengths.
  failures += check_known_answers();
  failures += check_boundary_lengths();
  failures += check_initial_state();

  // The chunked path and the reset.
  failures += check_chunked_update();
  failures += check_long_message();
  failures += check_final_resets();

  // The NULL and degenerate cases.
  failures += check_null();

  // The end of what the standard allows.
  failures += check_longest_message();
  failures += check_length_of_a_long_message();

  // The digest as a text.
  failures += check_hex_text();

  if (failures == 0) {
    return EXIT_SUCCESS;
  }
  return EXIT_FAILURE;
}
