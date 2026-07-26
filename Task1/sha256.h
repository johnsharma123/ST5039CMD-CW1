/* sha256.h - minimal, dependency-free SHA-256 and salted key-stretching helper.
 *
 * Implemented locally (FIPS 180-4) so that the authentication service builds on a
 * bare toolchain with no libcrypt/OpenSSL development headers present.
 *
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#ifndef AUTH_SHA256_H
#define AUTH_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32
#define AUTH_SALT_LEN     16
#define AUTH_KDF_ROUNDS   150000u

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[SHA256_DIGEST_LEN]);
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

/* Iterated salted digest: H^rounds(salt || secret). Deliberately slow so that an
 * attacker holding the credential file cannot test candidates cheaply. */
void auth_kdf(const char *secret, size_t secret_len,
              const uint8_t salt[AUTH_SALT_LEN], uint32_t rounds,
              uint8_t out[SHA256_DIGEST_LEN]);

/* Comparison whose execution time does not depend on where the first
 * differing byte occurs, closing a timing side channel. */
int ct_memcmp(const void *a, const void *b, size_t len);

void hex_encode(const uint8_t *in, size_t len, char *out);
int  hex_decode(const char *in, uint8_t *out, size_t out_len);

#endif /* AUTH_SHA256_H */
