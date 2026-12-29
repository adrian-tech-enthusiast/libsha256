# Upgrading libsha256

What a program has to change for each new major version of libsha256, with the newest first.

## From version 2 to version 3

The digest of a message is the same as before.

| Version 2 | Version 3 |
|---|---|
| The fields of `struct sha256` were public, and a hasher could stand on the stack | `sha256_create()` makes every hasher; the compiler reports each other use |
| After a refused piece, `sha256_update()` took the next ones, and `sha256_final()` gave a digest without the refused piece and returned 0 | Both return 1, and there is no digest: look at the status of `sha256_final()` |
| `sha256_to_hex()` returned nothing | It returns 0, or 1 when a pointer is `NULL`; old calls still compile |
| `sha256_to_hex()` with one buffer for the digest and the text wrote a wrong text | The text is right |
| `SHA256_STATE_WORDS` was in the header | It isn't any more; the compiler reports each use |
