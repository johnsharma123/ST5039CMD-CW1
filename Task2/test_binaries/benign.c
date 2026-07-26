/* benign.c - the control case: a well-behaved program that finishes on its own.
 * Establishes that the sandbox does not distort or penalise normal execution.
 * ST5039CMD CW1 Task 2. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    int i;
    printf("[benign] pid=%d starting; I intend to finish quickly\n", (int)getpid());
    fflush(stdout);
    for (i = 0; i < 3; i++) {
        printf("[benign] doing harmless work, step %d/3\n", i + 1);
        fflush(stdout);
        usleep(300000);
    }
    printf("[benign] finished cleanly, returning 0\n");
    return 0;
}
