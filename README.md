# libsha256

| **Language** | **Coverage** |
|---|---|
| ![C11](.github/language.svg) | [![coverage](.github/coverage.svg)](https://github.com/adrian-tech-enthusiast/libsha256/actions/workflows/unit-tests.yml) |

A C library that computes SHA-256 as the Secure Hash Standard defines it ([FIPS
180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)). It hashes a message of up to
2^64 - 1 bits to 32 bytes, so you can check that a file is the one you expect. The bytes are put
together one by one, so the result is the same on every machine.

## Features

- **One call for a message in memory:** `sha256_hash()` gives its digest, and asks for no memory.
- **Streaming:** give the hasher the bytes of a file in pieces of any size. The same message gives
  the same digest, however it is split.
- **Reusable:** `sha256_final()` writes the digest and resets the hasher, so one hasher serves many
  messages.
- **No digest of half a message:** when a piece is refused, the hasher remembers it, and
  `sha256_final()` gives an error.
- **Text output:** `sha256_final_hex()` ends a message with its digest as 64 characters, as
  `sha256sum` prints it. `sha256_to_hex()` makes the same text of a digest that you have already.
- **Text input:** `sha256_read_hex()` reads the digest at the beginning of a line, for example from
  a list of checksums. It refuses one that is too short, and the beginning of a longer hash.
- **Tested with NIST's examples:** `abc` and a message of 56 bytes, and also the empty message, a
  million times `a`, and the lengths around the edges of a block.

## Standards and papers

| Source | What the library takes from it | Where |
|---|---|---|
| [FIPS 180-4, Secure Hash Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf) (NIST, 2015), sections 4.1.2 and 4.2.2 | the six functions and the 64 constants of SHA-256 | each block of 64 bytes |
| the same, section 5.1.1 | the padding, with the length of the message at its end | `sha256_final()` |
| the same, section 5.3.3 | the initial hash value | the start of every message |
| the same, section 6.2.2 | the computation, in the order of its four steps | `block.c`, for each block of 64 bytes |
| [NIST's example values for SHA-256](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHA256.pdf) | the digests of `abc` and of a message of 56 bytes, step by step | the tests |

The library has SHA-256 alone, and none of the standard's other six algorithms. It takes whole
bytes, and the standard also allows a message that ends in the middle of one.

## Requirements

You need a C compiler, such as `gcc` or `clang`. This library comes first:

| Library | Version | What it does here |
|---|---|---|
| [liballocator](https://github.com/adrian-tech-enthusiast/liballocator#installation) | [3.2.1](https://github.com/adrian-tech-enthusiast/liballocator/releases/tag/v3.2.1) or later | gives the memory, and lets your program replace where it comes from |

The build also needs this one, which is only a header. `.github/build.sh` fetches it. A program that
uses libsha256 doesn't need it:

| Library | Version | What it does here |
|---|---|---|
| [libnum](https://github.com/adrian-tech-enthusiast/libnum#installation) | [1.5.0](https://github.com/adrian-tech-enthusiast/libnum/releases/tag/v1.5.0) or later | rotates the bits of a word, and gives the smaller of two sizes |

## Installation

The newest version is on the
[releases page](https://github.com/adrian-tech-enthusiast/libsha256/releases). These commands
install version 3.3.0:

1. Download the library and its header:

   ```bash
   VERSION=v3.3.0
   sudo curl -fL https://github.com/adrian-tech-enthusiast/libsha256/releases/download/$VERSION/libsha256.so -o /usr/local/lib/libsha256.so
   sudo curl -fL https://raw.githubusercontent.com/adrian-tech-enthusiast/libsha256/$VERSION/include/sha256.h -o /usr/local/include/sha256.h
   ```

2. Tell the system where it is. The second command prints the path when it is found:

   ```bash
   sudo ldconfig
   ldconfig -p | grep libsha256.so
   ```

To put the library into your program instead, download `libsha256.a` from the same release, and
`liballocator.a` from the one of liballocator, and link them in this order:

```bash
gcc -o my_program my_program.c libsha256.a liballocator.a
```

To build the library yourself, clone the repository, run `.github/build.sh`, and then
`sudo .github/build.sh install`, which writes to `/usr/local`, or to the folder in `PREFIX`.

## Usage

### Example 1: hash a message in memory

```c
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sha256.h>

int main(void) {
  // The message: NIST's first example.
  const char *message = "abc";
  size_t length = strlen(message);

  // Take its digest, and write it as a text.
  uint8_t digest[SHA256_DIGEST_SIZE];
  char hex[SHA256_HEX_SIZE];
  if (sha256_hash(message, length, digest) != 0 || sha256_to_hex(digest, hex) != 0) {
    fprintf(stderr, "Error: Could not hash the message.\n");
    return EXIT_FAILURE;
  }
  printf("%s\n", hex);

  return EXIT_SUCCESS;
}
```

It prints the digest that NIST gives for `abc`:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

### Example 2: hash a file in pieces

```c
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sha256.h>

int main(void) {
  // Open the file.
  FILE *stream = fopen("example.txt", "rb");
  if (stream == NULL) {
    perror("Error: Could not open example.txt");
    return EXIT_FAILURE;
  }

  // Create the hasher, then feed it the file in 4096-byte chunks.
  struct sha256 *hasher = sha256_create();
  if (hasher == NULL) {
    fprintf(stderr, "Error: Could not create the hasher.\n");
    fclose(stream);
    return EXIT_FAILURE;
  }
  uint8_t buffer[4096];
  size_t bytes_read = fread(buffer, 1, sizeof(buffer), stream);
  while (bytes_read > 0) {
    // A piece that is refused shows below: sha256_final_hex() gives an error then.
    (void)sha256_update(hasher, buffer, bytes_read);
    bytes_read = fread(buffer, 1, sizeof(buffer), stream);
  }

  // fread() gives 0 at the end of the file, and also when the file can't be read.
  int read_failed = ferror(stream);
  fclose(stream);

  // Take the digest and free the hasher.
  char hex[SHA256_HEX_SIZE];
  int final_status = sha256_final_hex(hasher, hex);
  sha256_destroy(hasher);
  if (read_failed != 0 || final_status != 0) {
    fprintf(stderr, "Error: Could not hash the file.\n");
    return EXIT_FAILURE;
  }
  printf("%s\n", hex);

  return EXIT_SUCCESS;
}
```

It prints what `sha256sum example.txt` prints for the file.

### Example 3: read a line of a list of checksums

A line that `sha256sum` prints has the digest, two spaces, and the name of the file. With `-b`, the
second character is a star:

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sha256.h>

int main(void) {
  const char *line = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt";
  char hex[SHA256_HEX_SIZE];
  const char *rest = NULL;
  int status = sha256_read_hex(line, hex, &rest);
  if (status != 0 || (strncmp(rest, "  ", 2) != 0 && strncmp(rest, " *", 2) != 0)) {
    fprintf(stderr, "Error: This is no line of a list of checksums.\n");
    return EXIT_FAILURE;
  }
  printf("file: %s\ndigest: %s\n", &rest[2], hex);

  return EXIT_SUCCESS;
}
```

It prints:

```text
file: abc.txt
digest: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

This refuses two kinds of lines, which begin with something else than the digest: `sha256sum` writes
a backslash first when the name of the file has a backslash or a line break in it, and with `--tag`
the digest stands at the end.

### Compiling

Save an example as `my_program.c`, and link it with both libraries:

```bash
gcc -o my_program my_program.c -lsha256 -lallocator
```

## API

Each function is described in [`include/sha256.h`](include/sha256.h).

| Function | What it does |
|---|---|
| `int sha256_hash(const void *data, size_t length, uint8_t digest_out[SHA256_DIGEST_SIZE])` | Writes the digest of a message in memory, and returns 0. Returns 1 and writes nothing for a length without data, for a message of more than 2^61 - 1 bytes, and without a place for the digest. |
| `struct sha256* sha256_create(void)` | Creates a hasher, ready for the first message. Gives `NULL` when the memory is missing. |
| `void sha256_destroy(struct sha256 *hasher)` | Frees a hasher; `NULL` does nothing. |
| `int sha256_update(struct sha256 *hasher, const void *data, size_t length)` | Takes the next piece of the message, of any size, and returns 0. Returns 1 without a hasher, for a length without data, and for a message of more than 2^61 - 1 bytes. After that, every further piece of this message is refused too. |
| `int sha256_final(struct sha256 *hasher, uint8_t digest_out[SHA256_DIGEST_SIZE])` | Writes the digest of the message, makes the hasher ready for another one, and returns 0. Returns 1 and writes nothing when a piece was refused, and when a pointer is `NULL`. |
| `int sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex_out[SHA256_HEX_SIZE])` | Writes a digest as 64 lowercase digits and the zero byte, and returns 0. The text may be written over the digest. Returns 1 when a pointer is `NULL`. |
| `int sha256_read_hex(const char *text, char hex_out[SHA256_HEX_SIZE], const char **rest_out)` | Reads the digest at the beginning of a text, writes it and the place behind it, and returns 0. Returns 1 and writes nothing when the text begins with something else than 64 lowercase digits, when a 65th hexadecimal digit follows, and when a pointer is `NULL`. |
| `int sha256_final_hex(struct sha256 *hasher, char hex_out[SHA256_HEX_SIZE])` | Does what `sha256_final()` and `sha256_to_hex()` do, in one call. Returns 1 and writes nothing in the cases of `sha256_final()`. |

The header also defines `SHA256_DIGEST_SIZE` (32), `SHA256_BLOCK_SIZE` (64) and `SHA256_HEX_SIZE`
(65).

## How it is built

| File | What it does |
|---|---|
| `hasher.c` | takes a message in pieces, cuts it into blocks, pads the last one, and gives the digest |
| `block.c` | changes the hash value by one block, in the 64 rounds of the standard |
| `hex.c` | writes a digest as a text, also as the end of a message, and reads such a text |

`hasher.c` calls `block.c`, and `hex.c` calls `hasher.c` to end a message. `hasher.h` says what a
hasher holds.

**The way of a message:** `sha256_update()` collects its bytes in the hasher. Each time 64 of them
are there, `block.c` changes the hash value by them. Whole blocks go to it directly, without a copy.
`sha256_final()` adds the padding and the length of the message, sends the last block, and writes
the hash value as the digest. `sha256_to_hex()` makes a text of it, and `sha256_final_hex()` does
both. `sha256_hash()` goes this whole way in one call, with a hasher of its own that needs no block
of memory. `sha256_read_hex()` goes the other way only as far as the text: it checks the digits, and
copies them.

`block.c` reads like section 6.2.2 of the standard: its functions have the names that the standard
gives them, and each comment has the number of its section or formula.

## From version 2 to version 3

The digest of a message is the same as before.

| Version 2 | Version 3 |
|---|---|
| The fields of `struct sha256` were public, and a hasher could stand on the stack | `sha256_create()` makes every hasher; the compiler reports each other use |
| After a refused piece, `sha256_update()` took the next ones, and `sha256_final()` gave a digest without the refused piece and returned 0 | Both return 1, and there is no digest: look at the status of `sha256_final()` |
| `sha256_to_hex()` returned nothing | It returns 0, or 1 when a pointer is `NULL`; old calls still compile |
| `sha256_to_hex()` with one buffer for the digest and the text wrote a wrong text | The text is right |
| `SHA256_STATE_WORDS` was in the header | It isn't any more; the compiler reports each use |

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
