/* mkcred.c - provisioning tool that writes the root-only credential store.
 *
 * Each record is  username:salt_hex:digest_hex  where the digest is the iterated
 * salted hash defined in sha256.h. No plaintext password is ever stored, and the
 * per-user salt means two users who choose the same password do not share a digest.
 *
 * Build: gcc -std=gnu11 -O2 -Wall -Wextra -o mkcred mkcred.c sha256.c
 * Usage: sudo ./mkcred /etc/authsvc/authdb alice:Str0ng!Pass bob:hunter2
 *
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sha256.h"

int main(int argc, char **argv)
{
    int fd, i;
    FILE *f;

    if (argc < 3) {
        fprintf(stderr, "usage: %s <db path> user:password [user:password ...]\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    /* O_EXCL is not used because provisioning is idempotent, but the mode is
     * 0600 from creation: there is never a window in which the file is readable. */
    fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fprintf(stderr, "mkcred: open %s: %s\n", argv[1], strerror(errno));
        return EXIT_FAILURE;
    }
    if (fchown(fd, 0, 0) != 0)
        fprintf(stderr, "mkcred: warning: fchown to root failed: %s\n",
                strerror(errno));
    if (fchmod(fd, 0600) != 0)
        fprintf(stderr, "mkcred: warning: fchmod 0600 failed: %s\n",
                strerror(errno));

    f = fdopen(fd, "w");
    if (!f) {
        fprintf(stderr, "mkcred: fdopen: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }

    fprintf(f, "# authsvc credential store - mode 0600, owner root\n");
    fprintf(f, "# format: username:salt(hex):sha256-iterated-digest(hex)\n");
    fprintf(f, "# key derivation: %u rounds\n", AUTH_KDF_ROUNDS);

    for (i = 2; i < argc; i++) {
        uint8_t salt[AUTH_SALT_LEN], digest[SHA256_DIGEST_LEN];
        char salt_hex[AUTH_SALT_LEN * 2 + 1];
        char dig_hex[SHA256_DIGEST_LEN * 2 + 1];
        char *sep, *user, *pass;
        int rfd;

        sep = strchr(argv[i], ':');
        if (!sep) {
            fprintf(stderr, "mkcred: skipping malformed entry '%s'\n", argv[i]);
            continue;
        }
        *sep = '\0';
        user = argv[i];
        pass = sep + 1;

        /* Salt from the kernel CSPRNG, not from rand(). */
        rfd = open("/dev/urandom", O_RDONLY);
        if (rfd < 0 || read(rfd, salt, AUTH_SALT_LEN) != AUTH_SALT_LEN) {
            fprintf(stderr, "mkcred: cannot read /dev/urandom\n");
            return EXIT_FAILURE;
        }
        close(rfd);

        auth_kdf(pass, strlen(pass), salt, AUTH_KDF_ROUNDS, digest);
        hex_encode(salt, AUTH_SALT_LEN, salt_hex);
        hex_encode(digest, SHA256_DIGEST_LEN, dig_hex);
        fprintf(f, "%s:%s:%s\n", user, salt_hex, dig_hex);
        printf("provisioned '%s' (salt %s)\n", user, salt_hex);

        /* Erase the plaintext from our own argv so it does not linger in the
         * process image, where /proc/<pid>/cmdline would expose it. */
        explicit_bzero(pass, strlen(pass));
    }

    fclose(f);
    printf("credential store written to %s (mode 0600, owner root)\n", argv[1]);
    return EXIT_SUCCESS;
}
