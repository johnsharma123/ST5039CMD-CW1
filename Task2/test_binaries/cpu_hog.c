/* cpu_hog.c - never terminates voluntarily and never sleeps.
 * Tests that the CPU budget is enforced by external observation rather than by
 * asking the program how much CPU it has used.
 * ST5039CMD CW1 Task 2. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    volatile unsigned long x = 0;
    printf("[cpu_hog] pid=%d entering an unbounded compute loop; "
           "I will never yield or exit\n", (int)getpid());
    fflush(stdout);
    for (;;)
        x += 1;                 /* volatile: the loop cannot be optimised away */
    return 0;                   /* unreachable */
}
