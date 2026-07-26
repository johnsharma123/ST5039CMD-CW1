/* fork_bomber.c - tries to escape supervision by multiplying.
 *
 * A naive supervisor that signals only the pid it forked would leave every
 * descendant running. Because the sandbox places the child in its own process
 * group and signals the negated pgid, the whole subtree is removed at once.
 *
 * The recursion is deliberately bounded so that the test cannot destabilise the
 * host if it is ever run outside the sandbox.
 *
 * ST5039CMD CW1 Task 2. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define MAX_CHILDREN 12

int main(void)
{
    int i;
    printf("[fork_bomber] pid=%d ppid=%d spawning up to %d descendants to try to "
           "outlive supervision\n",
           (int)getpid(), (int)getppid(), MAX_CHILDREN);
    fflush(stdout);

    for (i = 0; i < MAX_CHILDREN; i++) {
        pid_t p = fork();
        if (p < 0) {
            printf("[fork_bomber] fork refused at child %d: RLIMIT_NPROC held\n",
                   i);
            fflush(stdout);
            break;
        }
        if (p == 0) {
            /* Each descendant idles quietly, consuming a process slot. */
            for (;;) usleep(200000);
        }
        printf("[fork_bomber] spawned descendant pid=%d\n", (int)p);
        fflush(stdout);
        usleep(50000);
    }

    printf("[fork_bomber] parent now idling; descendants are still alive\n");
    fflush(stdout);
    for (;;) usleep(200000);
    return 0;
}
