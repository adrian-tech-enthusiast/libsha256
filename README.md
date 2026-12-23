# libsha256

| **Language** | **Coverage** |
|---|---|
| ![C11](.github/language.svg) | [![coverage](.github/coverage.svg)](https://github.com/adrian-tech-enthusiast/libsha256/actions/workflows/unit-tests.yml) |

A C library that computes SHA-256 as the Secure Hash Standard defines it
([FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)). It hashes a message of
up to 2^64 - 1 bits to 32 bytes, so you can check that a file is the one you expect. The bytes are put
together one by one, so the result is the same on every machine.

## Features

- **Streaming:** give the hasher the bytes of a file in pieces of any size. The same message gives
  the same digest, however it is split.
- **Reusable:** `sha256_final()` writes the digest and resets the hasher, so one hasher serves many
  messages.
- **Text output:** `sha256_to_hex()` writes a digest as 64 characters, as `sha256sum` prints it.
- **Tested with the standard's examples:** `abc`, the empty message, the 56-byte message, a million
  times `a`, and the lengths around the edges of a block.

## Requirements

You need a C compiler, such as `gcc` or `clang`. This library comes first:

| Library | Version | What it does here |
|---|---|---|
| [liballocator](https://github.com/adrian-tech-enthusiast/liballocator#installation) | [1.0.0](https://github.com/adrian-tech-enthusiast/liballocator/releases/tag/v1.0.0) or later | gives the memory, and lets your program replace where it comes from |

## Installation

The newest version is on the
[releases page](https://github.com/adrian-tech-enthusiast/libsha256/releases). These commands
install version 2.0.0:

1. Download the library and its header:

   ```bash
   VERSION=v2.0.0
   sudo curl -fL https://github.com/adrian-tech-enthusiast/libsha256/releases/download/$VERSION/libsha256.so -o /usr/local/lib/libsha256.so
   sudo curl -fL https://raw.githubusercontent.com/adrian-tech-enthusiast/libsha256/$VERSION/include/sha256.h -o /usr/local/include/sha256.h
   ```

2. Tell the system where it is. The second command prints the path when it is found:

   ```bash
   sudo ldconfig
   ldconfig -p | grep libsha256.so
   ```

To put the library into your program instead, link `libsha256.a` from the same release, and
`liballocator.a` after it. To build both yourself, clone the repository and run
`.github/build.sh install`, which writes to `/usr/local`, or to the folder in `PREFIX`.

## Usage

### Example 1: hash a message

```c
#include <sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
  // The message: FIPS 180-4's example.
  const char *message = "abc";

  // Create the hasher, feed it the message and take its digest.
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    fprintf(stderr, "Error: Could not create the hasher.\n");
    return EXIT_FAILURE;
  }
  int update_status = sha256_update(ctx, (const uint8_t *)message, strlen(message));
  uint8_t digest[SHA256_DIGEST_SIZE];
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if ((update_status != 0) || (final_status != 0)) {
    fprintf(stderr, "Error: Could not hash the message.\n");
    return EXIT_FAILURE;
  }

  // The hex string: FIPS 180-4's published digest of "abc".
  char hex[SHA256_HEX_SIZE];
  sha256_to_hex(digest, hex);
  printf("%s\n", hex);

  return EXIT_SUCCESS;
}
```

It prints the digest that the standard gives for `abc`:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

### Example 2: hash a file in pieces

```c
#include <sha256.h>
#include <stdio.h>
#include <stdlib.h>

int main(void) {
  // Open the file.
  FILE *stream = fopen("example.txt", "rb");
  if (stream == NULL) {
    perror("Error: Could not open example.txt");
    return EXIT_FAILURE;
  }

  // Create the hasher, then feed it the file in 4096-byte chunks.
  struct sha256 *ctx = sha256_create();
  if (ctx == NULL) {
    fprintf(stderr, "Error: Could not create the hasher.\n");
    fclose(stream);
    return EXIT_FAILURE;
  }
  uint8_t buffer[4096];
  size_t bytes_read = fread(buffer, 1, sizeof(buffer), stream);
  while (bytes_read > 0) {
    int update_status = sha256_update(ctx, buffer, bytes_read);
    if (update_status != 0) {
      fprintf(stderr, "Error: Could not hash the file.\n");
      sha256_destroy(ctx);
      fclose(stream);
      return EXIT_FAILURE;
    }
    bytes_read = fread(buffer, 1, sizeof(buffer), stream);
  }
  fclose(stream);

  // Take the digest, free the hasher and print the hex string.
  uint8_t digest[SHA256_DIGEST_SIZE];
  int final_status = sha256_final(ctx, digest);
  sha256_destroy(ctx);
  if (final_status != 0) {
    fprintf(stderr, "Error: Could not finish the hash.\n");
    return EXIT_FAILURE;
  }
  char hex[SHA256_HEX_SIZE];
  sha256_to_hex(digest, hex);
  printf("%s\n", hex);

  return EXIT_SUCCESS;
}
```

It prints what `sha256sum example.txt` prints for the file.

### Compiling

Save an example as `my_program.c`, and link it with both libraries:

```bash
gcc -o my_program my_program.c -lsha256 -lallocator
```

## API

Each function is described in [`include/sha256.h`](include/sha256.h).

| Function | What it does |
|---|---|
| `struct sha256 *sha256_create(void)` | Creates a hasher in its initial state; returns `NULL` on failure. |
| `void sha256_destroy(struct sha256 *ctx)` | Frees a hasher; `NULL` does nothing. |
| `int sha256_update(struct sha256 *ctx, const uint8_t *data, size_t length)` | Feeds the next bytes of the message, in chunks of any size; returns 0 on success, 1 on a `NULL` context, on `NULL` data with bytes, or when the message would be longer than 2^64 - 1 bits. A zero-length update succeeds and changes nothing. |
| `int sha256_final(struct sha256 *ctx, uint8_t digest[SHA256_DIGEST_SIZE])` | Pads the message, writes the 32-byte digest and resets the context, so the same hasher can hash another message; returns 0 on success, 1 on a `NULL` context or a `NULL` digest. |
| `void sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex[SHA256_HEX_SIZE])` | Encodes a digest as a 64-character lowercase hex string plus the `'\0'`; `NULL` does nothing. |

The header also defines `SHA256_DIGEST_SIZE` (32), `SHA256_BLOCK_SIZE` (64), `SHA256_STATE_WORDS`
(8) and `SHA256_HEX_SIZE` (65).

## Contributing

Bug reports and pull requests are welcome.

1. Fork the repository, and create a branch for your change.
2. Make the change with a test for it, and run `.github/build.sh`, which builds the library and runs
   the tests.
3. Open a pull request that says what you changed and why.

## License

This library is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).

## Contact

Mr. Adrián Morelos, <adrian.tech.enthusiast@gmail.com>
