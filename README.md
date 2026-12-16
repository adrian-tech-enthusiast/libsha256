## LibSHA256: A Lightweight C Library for SHA-256 Hashing.

`LibSHA256` provides SHA-256, written from scratch to [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), the Secure Hash Standard. It hashes a message of any length to a 32-byte digest: checking that an input file is the one a result came from needs a hash that is exact, streams any file in chunks, and depends on nothing, and this library is exactly that. The words are assembled byte by byte, big-endian, so the result does not depend on the host's byte order.

### Key Features

- **Streaming**: feed the hasher the bytes of a file in chunks of any size; the same message gives the same digest, however it is split.
- **Reusable**: `sha256_final` writes the digest and resets the context, so one hasher serves many messages without allocating again.
- **Hex output**: `sha256_to_hex` encodes a digest as a 64-character lowercase hex string, the form `sha256sum` prints.
- **Tested against the standard**: the FIPS 180-4 example, the empty message, the 56-byte NIST vector, the 1,000,000-'a' vector and the boundary lengths around the block's edges, in the library's tests.

### Prerequisites

Ensure you have a C compiler installed on your system, such as `gcc` or `clang`.

### Installation

To make sure you obtain the most updated stable version
of the [shared library](https://en.wikipedia.org/wiki/Library_(computing)#Shared_libraries)(a DLL in Windows or .so in
Unix/Linux), you'll download this software from
its [official Github repository](https://github.com/adrian-tech-enthusiast/libsha256).

First, confirm the latest version available in
their [releases page](https://github.com/adrian-tech-enthusiast/libsha256/releases). At the time of this writing,
the most current stable version is `1.0.0`.

1. The following command will download the `1.0.0` release and save the shared library file at
   /usr/local/lib/libsha256.so, which will make this library globally accessible to clients:

    ```bash
    sudo curl -L "https://github.com/adrian-tech-enthusiast/libsha256/releases/download/v1.0.0/libsha256.so" -o /usr/local/lib/libsha256.so
    ```

    The release also attaches the static library `libsha256.a`; download it the same way and link it directly
    (`gcc -o my_program my_program.c libsha256.a`) instead of the shared library.

2. Next, We need to tell the loader it is available for use, so let us update the cache, invoke the `ldconfig` utility,
   which configures the system's dynamic loader. This configuration ensures that the loader will find the newly
   published library:

    ```bash
    sudo ldconfig;
    ```

   That should create a link to our shared library and update the cache so it is available for immediate use. To verify
   you can run:

    ```bash
    ldconfig -p | grep sha256
    ```

3. Copy the library header file(`sha256.h`) to where it can be included in one of the C compiler's search path.
   Typical locations are `/usr/include` and `/usr/local/include`;

    ```bash
    sudo curl -L "https://raw.githubusercontent.com/adrian-tech-enthusiast/libsha256/v1.0.0/include/sha256.h" -o /usr/local/include/sha256.h;
    ```

   This allows the library header file to be included in your C project as follows:

    ```c
    #include <stdio.h>   /* standard input/output functions */
    #include <sha256.h>  /* SHA-256 hashing functions */
    ```
   Without this `#include`, the compiler would complain about missing declarations for the functions the
   library provides.

4. Finally, in order to compile your code with the library, add the link flag to the library during the compilation of
   your C project:

    ```bash
    gcc -o my_program my_program.c -lsha256
    ```

### API

The library's API is in `include/sha256.h`:

| Function | What it does |
|---|---|
| `struct sha256 *sha256_create(void)` | Creates a hasher in its initial state; returns `NULL` on failure. |
| `void sha256_destroy(struct sha256 *ctx)` | Frees a hasher; `NULL` does nothing. |
| `int sha256_update(struct sha256 *ctx, const uint8_t *data, size_t length)` | Feeds the next bytes of the message, in chunks of any size; returns 0 on success, 1 on a `NULL` context or `NULL` data with bytes. A zero-length update succeeds and changes nothing. |
| `int sha256_final(struct sha256 *ctx, uint8_t digest[SHA256_DIGEST_SIZE])` | Pads the message, writes the 32-byte digest and resets the context, so the same hasher can hash another message; returns 0 on success, 1 on a `NULL` context or a `NULL` digest. |
| `void sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char hex[SHA256_HEX_SIZE])` | Encodes a digest as a 64-character lowercase hex string plus the `'\0'`; `NULL` does nothing. |

The header also defines `SHA256_DIGEST_SIZE` (32), `SHA256_BLOCK_SIZE` (64), `SHA256_STATE_WORDS` (8) and `SHA256_HEX_SIZE` (65).

### Example Usage

##### Example 1: Hashing a Message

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
    int update_status = sha256_update(ctx, (const uint8_t *) message, strlen(message));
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

It prints the published digest:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

##### Example 2: Hashing a File in Chunks

The hasher streams, so a file is hashed by reading it in chunks and feeding each chunk to `sha256_update`:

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

It prints the same digest `sha256sum` prints for the file:

```bash
sha256sum example.txt
```

##### Compiling the Code

To compile your program, you might use a command like this, depending on your setup:

```bash
gcc -o my_program my_program.c -lsha256
```

Replace `my_program.c` with the name of your source file. Make sure that the libsha256 is correctly linked.

### Contributions

Contributions are what make the open-source community such an amazing place to learn, inspire, and create. Any
contributions you make are greatly appreciated.

1. Fork the Project
2. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
3. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the Branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

### License

This library is licensed under the `GNU General Public License v3.0` (GPL-3.0) License. See the LICENSE file for details.

### Contact

Mr. Adrián Morelos - adrian.tech.enthusiast@gmail.com
