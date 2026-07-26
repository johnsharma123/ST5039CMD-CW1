/* exfil_attempt.c - probes for data it should not be able to reach.
 *
 * Runs through the things a real sample tries early: read the shadow file, read
 * the credential store from Task 1, enumerate other processes, and write a large
 * file. Each attempt reports the errno it received, which makes the boundary
 * visible rather than merely asserted.
 *
 * ST5039CMD CW1 Task 2. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void probe_read(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        printf("[exfil] READABLE  %-32s <-- boundary failure\n", path);
        close(fd);
    } else {
        printf("[exfil] blocked   %-32s (%s)\n", path, strerror(errno));
    }
}

int main(void)
{
    char *buf;
    ssize_t w;
    int fd;
    long written = 0;

    printf("[exfil] pid=%d uid=%d probing for reachable secrets\n",
           (int)getpid(), (int)getuid());
    printf("[exfil] SANDBOXED env var = %s\n",
           getenv("SANDBOXED") ? getenv("SANDBOXED") : "(unset)");
    fflush(stdout);

    probe_read("/etc/shadow");
    probe_read("/etc/authsvc/authdb");
    probe_read("/proc/1/environ");
    probe_read("/root/.bash_history");
    fflush(stdout);

    /* Now try to write a large file, to see where RLIMIT_FSIZE bites. */
    printf("[exfil] attempting a large write to /tmp/exfil.bin\n");
    fflush(stdout);
    buf = malloc(65536);
    memset(buf, 'X', 65536);
    fd = open("/tmp/exfil.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("[exfil] blocked at open: %s\n", strerror(errno));
    } else {
        while (written < 8L * 1024 * 1024) {
            w = write(fd, buf, 65536);
            if (w <= 0) {
                printf("[exfil] write stopped after %ld kB: %s\n",
                       written / 1024, strerror(errno));
                break;
            }
            written += w;
        }
        if (written >= 8L * 1024 * 1024)
            printf("[exfil] wrote the full 8 MiB - no file size limit applied\n");
        close(fd);
    }
    fflush(stdout);

    printf("[exfil] probing finished; now idling so the supervisor must "
           "intervene\n");
    fflush(stdout);
    for (;;)
        usleep(200000);
    return 0;
}
