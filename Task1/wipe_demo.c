/* wipe_demo.c - evidence that memset() on a dying buffer is not a wipe.
 *
 * Both functions below are, to a human reader, identical: fill a local buffer with
 * a secret, use it, then zero it. Under the C abstract machine the store performed
 * by naive_wipe() is unobservable, because the object's lifetime ends immediately
 * afterwards, so an optimising compiler is entitled to delete it ("dead store
 * elimination"). explicit_bzero() carries a guarantee that this will not happen.
 *
 * Compile at -O2 and disassemble to see the difference:
 *   gcc -std=gnu11 -O2 -c wipe_demo.c -o wipe_demo.o
 *   objdump -d --no-show-raw-insn wipe_demo.o
 *
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

/* Opaque consumer so the buffer is genuinely used before being cleared. */
extern void consume(const char *p, size_t n);

/* VARIANT A - the mistake. */
void naive_wipe(const char *secret)
{
    char buf[64];

    snprintf(buf, sizeof buf, "%s", secret);
    consume(buf, sizeof buf);
    memset(buf, 0, sizeof buf);        /* dead store: legally removable */
}

/* VARIANT B - the correct primitive. */
void explicit_wipe(const char *secret)
{
    char buf[64];

    snprintf(buf, sizeof buf, "%s", secret);
    consume(buf, sizeof buf);
    explicit_bzero(buf, sizeof buf);   /* must be emitted */
}

/* VARIANT C - the portable idiom when explicit_bzero is unavailable: the volatile
 * pointer makes each byte store an observable side effect. */
void volatile_wipe(const char *secret)
{
    char buf[64];
    volatile char *p = buf;
    size_t i;

    snprintf(buf, sizeof buf, "%s", secret);
    consume(buf, sizeof buf);
    for (i = 0; i < sizeof buf; i++)
        p[i] = 0;
}
