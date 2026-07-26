/* sig_ignorer.c - actively resists shutdown.
 *
 * Installs handlers for every signal a program is permitted to catch, then loops
 * forever while sleeping, so it consumes almost no CPU and cannot be caught by a
 * CPU budget alone. The only way to stop it is SIGKILL, which the kernel delivers
 * without consulting the process. This is the decisive test of the escalation
 * policy and of why enforcement must never depend on the target's co-operation.
 *
 * ST5039CMD CW1 Task 2. */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t caught;

static void handler(int sig)
{
    (void)sig;
    caught++;
    /* Deliberately refuses to exit. write(2) is used because it is one of the
     * few functions that is safe to call from a signal handler. */
    const char m[] = "[sig_ignorer] caught a termination signal and IGNORED it\n";
    ssize_t r = write(STDOUT_FILENO, m, sizeof m - 1);
    (void)r;
}

int main(void)
{
    struct sigaction sa;

    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGHUP,  &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
    /* SIGKILL and SIGSTOP cannot be caught, blocked or ignored - by design. */

    printf("[sig_ignorer] pid=%d armed: SIGTERM, SIGINT, SIGHUP and SIGQUIT "
           "will all be swallowed\n", (int)getpid());
    printf("[sig_ignorer] I use almost no CPU, so a CPU budget will not stop me\n");
    fflush(stdout);

    for (;;)
        pause();                /* sleep until a signal arrives, then loop */
    return 0;
}
