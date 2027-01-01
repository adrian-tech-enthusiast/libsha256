# Upgrading libsha256

What a program has to change for each new major version of libsha256, with the newest first.

## From version 3 to version 4

The digest of a message is the same as before.

| Version 3 | Version 4 |
|---|---|
| Each call that can fail gave 0 or 1 | It gives an `enum sha256_status`, which says why. `SHA256_OK` is 0, so `== 0` still compiles; `== 1` finds only `SHA256_BAD_ARGUMENT`, so compare with `SHA256_OK` |
| `sha256_hash_stream(stream, digest)` left its reason in `errno` | `sha256_hash_stream(stream, digest, &system_error)` writes the system's number into its last parameter, which may be `NULL`; the compiler reports each old call |
| A stream of more than 2^61 - 1 bytes gave `EFBIG`, and a missing pointer `EINVAL` | `SHA256_TOO_LARGE` and `SHA256_BAD_ARGUMENT` |
| `sha256_create()` made a hasher, and `sha256_destroy()` freed it | `struct sha256 hasher = sha256_start();` is a variable of the program, and nothing has to be freed. The other calls take `&hasher`; the compiler reports each old use |
| `sha256_read_hex()` left the place of the rest as it was after a refusal | It is `NULL` then |
| `sha256_read_hex()` and a look at the rest read a text that has to be a digest and nothing else | `sha256_read_whole_hex()` does both. The old way still works |
| The library needed `liballocator` | It needs no other library: leave out `-lallocator` when the program doesn't use it itself |
| `sha256.h` was the only header | It includes `sha256_status_codes.h`, which has to be installed too |

The file of the library has its main version in its name now: `libsha256.so.4`, with
`libsha256.so` as a link to it. The README has both commands. A program that is linked again looks
for `libsha256.so.4` then, and never starts with another main version.

## From version 2 to version 3

The digest of a message is the same as before.

| Version 2 | Version 3 |
|---|---|
| The fields of `struct sha256` were public, and a hasher could stand on the stack | `sha256_create()` makes every hasher; the compiler reports each other use |
| After a refused piece, `sha256_update()` took the next ones, and `sha256_final()` gave a digest without the refused piece and returned 0 | Both return 1, and there is no digest: look at the status of `sha256_final()` |
| `sha256_to_hex()` returned nothing | It returns 0, or 1 when a pointer is `NULL`; old calls still compile |
| `sha256_to_hex()` with one buffer for the digest and the text wrote a wrong text | The text is right |
| `SHA256_STATE_WORDS` was in the header | It isn't any more; the compiler reports each use |
