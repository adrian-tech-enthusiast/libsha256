# libsha256

| **Language** | **Coverage** |
|---|---|
| ![C11](.github/language.svg) | [![coverage](.github/coverage.svg)](https://github.com/adrian-tech-enthusiast/libsha256/actions/workflows/unit-tests.yml) |

A C library that computes SHA-256 as the Secure Hash Standard defines it ([FIPS
180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)). It hashes a message of up to
2^64 - 1 bits to 32 bytes, so you can check that a file is the one you expect. The bytes are put
together one by one, so the result is the same on every machine.

## Features

- **One call for a message in memory:** `sha256_hash_hex()` gives its digest as a text, and
  `sha256_hash()` as 32 bytes. Neither asks for memory.
- **One call for an open file:** `sha256_hash_stream_hex()` and `sha256_hash_stream()` read a stream
  to its end, also a pipe or the standard input. A read that fails gives an error, and never the
  digest of a part.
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
| [liballocator](https://github.com/adrian-tech-enthusiast/liballocator#installation) | [3.3.0](https://github.com/adrian-tech-enthusiast/liballocator/releases/tag/v3.3.0) or later | gives the memory, and lets your program replace where it comes from |

The build also needs this one, which is only a header. `.github/build.sh` fetches it. A program that
uses libsha256 doesn't need it:

| Library | Version | What it does here |
|---|---|---|
| [libnum](https://github.com/adrian-tech-enthusiast/libnum#installation) | [1.9.0](https://github.com/adrian-tech-enthusiast/libnum/releases/tag/v1.9.0) or later | rotates the bits of a word, and gives the smaller of two sizes |

Only the tests need [libtest](https://github.com/adrian-tech-enthusiast/libtest), and
`.github/build.sh` fetches it.

## Installation

The newest version is on the
[releases page](https://github.com/adrian-tech-enthusiast/libsha256/releases). These commands
install version 3.5.0:

1. Download the library and its header:

   ```bash
   VERSION=v3.5.0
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sha256.h>

int main(void) {
  // The message: NIST's first example.
  const char *message = "abc";
  size_t length = strlen(message);

  // Take its digest as a text.
  char hex[SHA256_HEX_SIZE];
  if (sha256_hash_hex(message, length, hex) != 0) {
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

### Example 2: hash a file

```c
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

  // Take the digest of all its bytes as a text.
  char hex[SHA256_HEX_SIZE];
  if (sha256_hash_stream_hex(stream, hex) != 0) {
    perror("Error: Could not hash example.txt");
    fclose(stream);
    return EXIT_FAILURE;
  }
  fclose(stream);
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
| `int sha256_hash_hex(const void *data, size_t length, char hex_out[SHA256_HEX_SIZE])` | Does what `sha256_hash()` and `sha256_to_hex()` do, in one call. Returns 1 and writes nothing in the cases of `sha256_hash()`. |
| `int sha256_hash_stream(FILE *stream, uint8_t digest_out[SHA256_DIGEST_SIZE])` | Writes the digest of the bytes from where the stream stands to its end, and returns 0. Returns 1 and writes nothing when a read fails, for more than 2^61 - 1 bytes, and when a pointer is `NULL`; `errno` has the reason. |
| `int sha256_hash_stream_hex(FILE *stream, char hex_out[SHA256_HEX_SIZE])` | Does what `sha256_hash_stream()` and `sha256_to_hex()` do, in one call. Returns 1 and writes nothing in the cases of `sha256_hash_stream()`, with the same reason in `errno`. |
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
| `hasher.c` | takes a message in pieces, also from a stream, cuts it into blocks, pads the last one, and gives the digest |
| `block.c` | changes the hash value by one block, in the 64 rounds of the standard |
| `hex.c` | writes a digest as a text, also that of a whole message, and reads such a text |

`hasher.c` calls `block.c`, and `hex.c` calls `hasher.c` for the digest of a message. `hasher.h`
says what a hasher holds.

**The way of a message:** `sha256_update()` collects its bytes in the hasher. Each time 64 of them
are there, `block.c` changes the hash value by them. Whole blocks go to it directly, without a copy.
`sha256_final()` adds the padding and the length of the message, sends the last block, and writes
the hash value as the digest. `sha256_to_hex()` makes a text of it, and `sha256_final_hex()` does
both. `sha256_hash()` and `sha256_hash_stream()` go this whole way in one call, with a hasher of
their own that needs no block of memory. `sha256_hash_hex()` and `sha256_hash_stream_hex()` also
make the text. `sha256_read_hex()` goes the other way only as far as the text: it checks the digits,
and copies them.

`block.c` reads like section 6.2.2 of the standard: its functions have the names that the standard
gives them, and each comment has the number of its section or formula.

## Upgrading

[UPGRADING.md](UPGRADING.md) says what a program has to change for each new major version.

## Contributing

Bug reports and pull requests are welcome.

1. Fork the repository, and create a branch for your change.
2. Make the change with a test for it, and run `.github/build.sh`, which builds the library and runs
   the tests.
3. Open a pull request that says what you changed and why.

What you send in comes under Apache-2.0 too, as section 5 of the license says.

## License

[Apache License 2.0](LICENSE), from version 3.5.0 on. You may use, change and pass on the library,
also in a program that is closed or sold. The license, the copyright lines and [NOTICE](NOTICE) have
to stay with it, and a file that you change has to say so. The versions before stay under the GNU
General Public License v3.0.

To credit the library, name it with its author and its address:

> libsha256 by Adrián Morelos,
> https://github.com/adrian-tech-enthusiast/libsha256

[CITATION.cff](CITATION.cff) has the same for a program that writes a list of references.

## Contact

Mr. Adrián Morelos, <adrian.tech.enthusiast@gmail.com>
