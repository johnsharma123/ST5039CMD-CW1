/* mem_hog.c - allocates and, crucially, touches memory without limit.
 *
 * Touching matters: Linux commits pages lazily, so an untouched allocation does
 * not appear in the resident set. Writing to each page forces genuine residency,
 * which is what the supervisor observes in /proc/<pid>/stat.
 *
 * ST5039CMD CW1 Task 2. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHUNK (4 * 1024 * 1024)   /* 4 MiB per step */

int main(void)
{
    long total = 0;
    int step = 0;

    printf("[mem_hog] pid=%d allocating 4MiB at a time and touching every page\n",
           (int)getpid());
    fflush(stdout);

    for (;;) {
        char *p = malloc(CHUNK);
        if (!p) {
            printf("[mem_hog] malloc refused after %ld MiB - the kernel's "
                   "RLIMIT_AS stopped me at the source\n", total / (1024 * 1024));
            fflush(stdout);
            /* Spin so the supervisor's memory ceiling is also exercised. */
            for (;;) usleep(100000);
        }
        memset(p, 0xAB, CHUNK);          /* force the pages resident */
        total += CHUNK;
        if (++step % 4 == 0) {
            printf("[mem_hog] resident total now ~%ld MiB\n",
                   total / (1024 * 1024));
            fflush(stdout);
        }
        usleep(20000);
    }
    return 0;
}
