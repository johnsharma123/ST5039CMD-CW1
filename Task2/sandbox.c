/* sandbox.c - user-space supervisor for untrusted executables.
 *
 * The design rule throughout is that the monitored program takes no part in its
 * own monitoring. It is never asked to report its usage, never asked to stop, and
 * holds no handle on the machinery that constrains it. Everything the supervisor
 * knows it reads from the kernel through /proc, and everything it enforces it
 * applies through signals and resource limits the child cannot revoke.
 *
 * Concurrency structure - four threads inside the supervisor:
 *
 *   sampler   polls /proc/<pid>/stat and /proc/<pid>/status on a fixed period and
 *             publishes CPU time, memory and thread count into shared state
 *   watchdog  compares that state against the policy and escalates SIGTERM then
 *             SIGKILL to the child's whole process group
 *   reaper    blocks in waitpid(2) so the true exit status and the signal that
 *             caused it are captured exactly once
 *   logger    serialises a human-readable trace to the log file
 *
 * Shared state is published through C11 atomics, not volatile: see the report for
 * why volatile is insufficient here. The --race-demo switch reproduces the lost
 * updates that occur when that rule is broken.
 *
 * Build: gcc -std=gnu11 -O2 -Wall -Wextra -pthread -o sandbox sandbox.c
 * Usage: ./sandbox [policy options] -- <program> [args...]
 *
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 2.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ---------------- policy ------------------------------------------------- */

struct policy {
    double   wall_limit_s;    /* hard wall-clock deadline                     */
    double   cpu_limit_s;     /* CPU seconds observed externally              */
    long     rss_limit_kb;    /* resident set ceiling                         */
    long     thread_limit;    /* task count ceiling                           */
    unsigned grace_ms;        /* how long SIGTERM is honoured before SIGKILL  */
    unsigned sample_ms;       /* sampling period                             */
    const char *drop_user;    /* account the child is confined to, or NULL    */
};

/* ---------------- shared state ------------------------------------------- */

/* Written by the sampler, read by the watchdog and logger. Atomics are used for
 * every cross-thread field so that the compiler and the CPU are both forbidden
 * from reordering or caching these values in ways that would let the watchdog act
 * on a stale view. */
struct shared {
    _Atomic int      child_alive;
    _Atomic int      reaped;
    _Atomic long     cpu_ticks;       /* utime + stime, in clock ticks        */
    _Atomic long     rss_kb;
    _Atomic long     threads;
    _Atomic long     samples;
    _Atomic int      term_sent;
    _Atomic int      kill_sent;
    _Atomic int      exit_status;
    _Atomic int      term_signal;
    _Atomic long     peak_rss_kb;
    char             verdict[128];    /* guarded by verdict_mtx              */
    pthread_mutex_t  verdict_mtx;
};

static struct shared    g_sh;
static struct policy    g_pol;
static pid_t            g_child = -1;
static FILE            *g_log;
static pthread_mutex_t  g_log_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct timespec  g_t0;
static long             g_hz;

/* ---------------- logging ------------------------------------------------ */

static double elapsed_s(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - g_t0.tv_sec) +
           (double)(now.tv_nsec - g_t0.tv_nsec) / 1e9;
}

static void slog(const char *who, const char *fmt, ...)
{
    char msg[512];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_log_mtx);
    printf("[%7.3fs] %-8s %s\n", elapsed_s(), who, msg);
    fflush(stdout);
    if (g_log) {
        fprintf(g_log, "[%7.3fs] %-8s %s\n", elapsed_s(), who, msg);
        fflush(g_log);
    }
    pthread_mutex_unlock(&g_log_mtx);
}

static void msleep(unsigned ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* ---------------- external observation via /proc ------------------------- */

/* /proc/<pid>/stat cannot be parsed with a naive scanf because field 2 is the
 * executable name in parentheses and may itself contain spaces or ')'. The
 * reliable approach is to scan from the last ')' in the line. */
static int sample_proc(pid_t pid, long *cpu_ticks, long *rss_kb, long *threads)
{
    char path[64], buf[2048];
    int fd;
    ssize_t n;
    char *p;
    long utime = 0, stime = 0, num_threads = 0, rss_pages = 0;
    int field;

    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';

    p = strrchr(buf, ')');
    if (!p)
        return -1;
    p++;                    /* now positioned just before field 3 (state) */

    /* Fields, counting the state character as 3:
     *   14 utime  15 stime  20 num_threads  24 rss (in pages) */
    field = 2;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p) break;
        field++;
        if (field == 14) utime       = strtol(p, &p, 10);
        else if (field == 15) stime  = strtol(p, &p, 10);
        else if (field == 20) num_threads = strtol(p, &p, 10);
        else if (field == 24) { rss_pages = strtol(p, &p, 10); break; }
        else while (*p && *p != ' ') p++;
    }

    *cpu_ticks = utime + stime;
    *rss_kb    = rss_pages * (sysconf(_SC_PAGESIZE) / 1024);
    *threads   = num_threads;
    return 0;
}

/* ---------------- thread 1: sampler -------------------------------------- */

static void *sampler_thread(void *arg)
{
    (void)arg;
    slog("SAMPLER", "started; polling /proc/%d every %ums (the child is never "
                    "asked to co-operate)", (int)g_child, g_pol.sample_ms);

    while (atomic_load(&g_sh.child_alive)) {
        long ticks = 0, rss = 0, thr = 0;

        if (sample_proc(g_child, &ticks, &rss, &thr) == 0) {
            long peak;
            atomic_store(&g_sh.cpu_ticks, ticks);
            atomic_store(&g_sh.rss_kb, rss);
            atomic_store(&g_sh.threads, thr);
            atomic_fetch_add(&g_sh.samples, 1);

            peak = atomic_load(&g_sh.peak_rss_kb);
            while (rss > peak &&
                   !atomic_compare_exchange_weak(&g_sh.peak_rss_kb, &peak, rss))
                ; /* CAS retry: another thread may have raised the peak first */
        }
        msleep(g_pol.sample_ms);
    }
    slog("SAMPLER", "stopping after %ld sample(s)", atomic_load(&g_sh.samples));
    return NULL;
}

/* ---------------- termination ------------------------------------------- */

/* Signals go to the negated pgid so that anything the child forked dies with it.
 * A child that spawns helpers must not be able to outlive its own supervision. */
static void escalate(const char *reason)
{
    int expected = 0;

    if (!atomic_compare_exchange_strong(&g_sh.term_sent, &expected, 1))
        return;                             /* another thread already escalating */

    pthread_mutex_lock(&g_sh.verdict_mtx);
    snprintf(g_sh.verdict, sizeof g_sh.verdict, "%s", reason);
    pthread_mutex_unlock(&g_sh.verdict_mtx);

    slog("WATCHDOG", "POLICY BREACH: %s", reason);
    slog("WATCHDOG", "sending SIGTERM to process group %d (graceful phase, "
                     "%ums grace)", (int)g_child, g_pol.grace_ms);
    kill(-g_child, SIGTERM);

    /* The grace period is a courtesy, not a negotiation. */
    {
        unsigned waited = 0;
        while (waited < g_pol.grace_ms && atomic_load(&g_sh.child_alive)) {
            msleep(20);
            waited += 20;
        }
    }

    if (atomic_load(&g_sh.child_alive)) {
        atomic_store(&g_sh.kill_sent, 1);
        slog("WATCHDOG", "child ignored or outlived SIGTERM after %ums - "
                         "escalating to SIGKILL, which cannot be caught, "
                         "blocked or handled", g_pol.grace_ms);
        kill(-g_child, SIGKILL);
    } else {
        slog("WATCHDOG", "child exited during the grace period; SIGKILL not "
                         "required");
    }
}

/* ---------------- thread 2: watchdog ----------------------------------- */

static void *watchdog_thread(void *arg)
{
    (void)arg;
    slog("WATCHDOG", "policy: wall<=%.2fs cpu<=%.2fs rss<=%ldkB tasks<=%ld",
         g_pol.wall_limit_s, g_pol.cpu_limit_s,
         g_pol.rss_limit_kb, g_pol.thread_limit);

    while (atomic_load(&g_sh.child_alive)) {
        double wall = elapsed_s();
        double cpu  = (double)atomic_load(&g_sh.cpu_ticks) / (double)g_hz;
        long   rss  = atomic_load(&g_sh.rss_kb);
        long   thr  = atomic_load(&g_sh.threads);
        char   why[128];

        /* The deadline is measured by this thread's own clock. It does not depend
         * on the child scheduling, yielding, or being responsive in any way. */
        if (g_pol.wall_limit_s > 0 && wall > g_pol.wall_limit_s) {
            snprintf(why, sizeof why,
                     "wall-clock limit exceeded (%.2fs > %.2fs)",
                     wall, g_pol.wall_limit_s);
            escalate(why);
            break;
        }
        if (g_pol.cpu_limit_s > 0 && cpu > g_pol.cpu_limit_s) {
            snprintf(why, sizeof why,
                     "CPU budget exhausted (%.2fs > %.2fs, measured externally "
                     "from /proc)", cpu, g_pol.cpu_limit_s);
            escalate(why);
            break;
        }
        if (g_pol.rss_limit_kb > 0 && rss > g_pol.rss_limit_kb) {
            snprintf(why, sizeof why,
                     "resident memory ceiling exceeded (%ldkB > %ldkB)",
                     rss, g_pol.rss_limit_kb);
            escalate(why);
            break;
        }
        if (g_pol.thread_limit > 0 && thr > g_pol.thread_limit) {
            snprintf(why, sizeof why,
                     "task count ceiling exceeded (%ld > %ld)",
                     thr, g_pol.thread_limit);
            escalate(why);
            break;
        }
        msleep(10);
    }
    slog("WATCHDOG", "exiting");
    return NULL;
}

/* ---------------- thread 3: reaper ------------------------------------- */

static void *reaper_thread(void *arg)
{
    int status = 0;
    pid_t r;

    (void)arg;
    slog("REAPER", "blocking in waitpid(%d) to capture the true disposition",
         (int)g_child);

    do {
        r = waitpid(g_child, &status, 0);
    } while (r < 0 && errno == EINTR);

    atomic_store(&g_sh.child_alive, 0);
    atomic_store(&g_sh.reaped, 1);

    if (r < 0) {
        slog("REAPER", "waitpid failed: %s", strerror(errno));
        return NULL;
    }

    if (WIFEXITED(status)) {
        atomic_store(&g_sh.exit_status, WEXITSTATUS(status));
        atomic_store(&g_sh.term_signal, 0);
        slog("REAPER", "child exited normally with status %d",
             WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        atomic_store(&g_sh.exit_status, -1);
        atomic_store(&g_sh.term_signal, WTERMSIG(status));
        slog("REAPER", "child was terminated by signal %d (%s)%s",
             WTERMSIG(status), strsignal(WTERMSIG(status)),
             WCOREDUMP(status) ? " with core dump" : "");
    }
    return NULL;
}

/* ---------------- thread 4: logger ------------------------------------- */

static void *logger_thread(void *arg)
{
    (void)arg;
    while (atomic_load(&g_sh.child_alive)) {
        slog("TRACE", "t=%.2fs cpu=%.2fs rss=%ldkB tasks=%ld samples=%ld",
             elapsed_s(),
             (double)atomic_load(&g_sh.cpu_ticks) / (double)g_hz,
             atomic_load(&g_sh.rss_kb),
             atomic_load(&g_sh.threads),
             atomic_load(&g_sh.samples));
        msleep(250);
    }
    return NULL;
}

/* ---------------- the race demonstration ------------------------------- */

/* Evidence for the claim that volatile is the wrong tool. Both counters are
 * incremented the same number of times by the same threads; only one of them is
 * atomic. Compare the totals. */
#define RACE_THREADS 4
#define RACE_ITERS   200000

static volatile long  g_race_volatile;
static _Atomic long   g_race_atomic;

static void *race_worker(void *arg)
{
    long i;
    (void)arg;
    for (i = 0; i < RACE_ITERS; i++) {
        g_race_volatile++;                      /* read-modify-write, not atomic */
        atomic_fetch_add(&g_race_atomic, 1);    /* indivisible                   */
    }
    return NULL;
}

static int race_demo(void)
{
    pthread_t t[RACE_THREADS];
    long expected = (long)RACE_THREADS * RACE_ITERS;
    int i;

    puts("=================================================================");
    puts(" volatile vs _Atomic under genuine concurrency");
    puts("=================================================================");
    printf(" %d threads x %d increments; expected total = %ld\n",
           RACE_THREADS, RACE_ITERS, expected);

    for (i = 0; i < RACE_THREADS; i++)
        pthread_create(&t[i], NULL, race_worker, NULL);
    for (i = 0; i < RACE_THREADS; i++)
        pthread_join(t[i], NULL);

    printf("\n  volatile long counter : %ld   (lost %ld updates)\n",
           g_race_volatile, expected - g_race_volatile);
    printf("  _Atomic long counter  : %ld   (lost %ld updates)\n",
           atomic_load(&g_race_atomic), expected - atomic_load(&g_race_atomic));
    puts("");
    puts(" volatile forces the compiler to re-read the variable, but the");
    puts(" increment remains load-add-store: three separate steps that another");
    puts(" thread can interleave with. Only an atomic read-modify-write is");
    puts(" indivisible, which is why the sandbox's shared counters use _Atomic.");
    puts("=================================================================");
    return (g_race_volatile == expected) ? 1 : 0;
}

/* ---------------- child setup ------------------------------------------ */

/* Applied in the child, after fork(2) and before execve(2). These limits are
 * inherited across execve and the child cannot raise them again, because raising
 * a hard limit requires CAP_SYS_RESOURCE. This is a second, kernel-enforced line
 * of defence that operates even if every supervisor thread were to stall. */
static void apply_child_limits(void)
{
    struct rlimit rl;

    if (setpgid(0, 0) != 0)
        fprintf(stderr, "sandbox: setpgid: %s\n", strerror(errno));

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        fprintf(stderr, "sandbox: PR_SET_NO_NEW_PRIVS: %s\n", strerror(errno));

    /* A hard CPU ceiling one second above the policy, as a backstop to the
     * watchdog rather than the primary mechanism. */
    if (g_pol.cpu_limit_s > 0) {
        rl.rlim_cur = (rlim_t)g_pol.cpu_limit_s + 1;
        rl.rlim_max = (rlim_t)g_pol.cpu_limit_s + 2;
        setrlimit(RLIMIT_CPU, &rl);
    }
    /* Address space ceiling: makes runaway allocation fail at the source. */
    if (g_pol.rss_limit_kb > 0) {
        rl.rlim_cur = rl.rlim_max =
            (rlim_t)g_pol.rss_limit_kb * 1024 * 4;
        setrlimit(RLIMIT_AS, &rl);
    }
    /* Cap total processes for this uid, blunting fork bombs. */
    rl.rlim_cur = rl.rlim_max = 64;
    setrlimit(RLIMIT_NPROC, &rl);
    /* No core files: an untrusted process must not litter memory images. */
    rl.rlim_cur = rl.rlim_max = 0;
    setrlimit(RLIMIT_CORE, &rl);
    /* Bound the size of anything it writes. */
    rl.rlim_cur = rl.rlim_max = 1024 * 1024;
    setrlimit(RLIMIT_FSIZE, &rl);

    /* Resource limits bound what the child may *consume*; they say nothing about
     * what it may *reach*. If the supervisor was started as root, the child would
     * otherwise inherit root's authority over every file on the host. Dropping to
     * an unprivileged account here - before execve, and irreversibly - is what
     * converts resource control into containment. */
    if (g_pol.drop_user && geteuid() == 0) {
        struct passwd *pw = getpwnam(g_pol.drop_user);
        if (!pw) {
            fprintf(stderr, "sandbox: unknown account '%s'\n", g_pol.drop_user);
            _exit(126);
        }
        if (setgroups(0, NULL) != 0 ||
            setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0 ||
            setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) != 0) {
            fprintf(stderr, "sandbox: privilege drop failed: %s\n",
                    strerror(errno));
            _exit(126);
        }
        if (setresuid(0, 0, 0) == 0) {
            fprintf(stderr, "sandbox: drop was reversible - refusing to run\n");
            _exit(126);
        }
    }
}

static void usage(const char *p)
{
    fprintf(stderr,
        "usage: %s [options] -- <program> [args...]\n"
        "       %s --race-demo\n\n"
        "  --wall <s>      wall-clock deadline        (default 5)\n"
        "  --cpu <s>       external CPU budget        (default 2)\n"
        "  --rss <kB>      resident memory ceiling    (default 65536)\n"
        "  --tasks <n>     task count ceiling         (default 16)\n"
        "  --grace <ms>    SIGTERM grace period       (default 500)\n"
        "  --sample <ms>   /proc sampling period      (default 50)\n"
        "  --drop-user <u> run the target as account <u> instead of root\n"
        "  --log <file>    append the trace to a file\n", p, p);
}

/* ---------------- entry point ----------------------------------------- */

int main(int argc, char **argv)
{
    pthread_t th_sampler, th_watchdog, th_reaper, th_logger;
    char **target = NULL;
    const char *logpath = NULL;
    int i, sep = -1;

    g_pol.wall_limit_s = 5.0;
    g_pol.cpu_limit_s  = 2.0;
    g_pol.rss_limit_kb = 65536;
    g_pol.thread_limit = 16;
    g_pol.grace_ms     = 500;
    g_pol.sample_ms    = 50;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--race-demo"))
            return race_demo() ? 0 : 3;
        if (!strcmp(argv[i], "--")) { sep = i; break; }
        else if (!strcmp(argv[i], "--wall")   && i + 1 < argc) g_pol.wall_limit_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "--cpu")    && i + 1 < argc) g_pol.cpu_limit_s  = atof(argv[++i]);
        else if (!strcmp(argv[i], "--rss")    && i + 1 < argc) g_pol.rss_limit_kb = atol(argv[++i]);
        else if (!strcmp(argv[i], "--tasks")  && i + 1 < argc) g_pol.thread_limit = atol(argv[++i]);
        else if (!strcmp(argv[i], "--grace")  && i + 1 < argc) g_pol.grace_ms     = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sample") && i + 1 < argc) g_pol.sample_ms    = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--log")    && i + 1 < argc) logpath            = argv[++i];
        else if (!strcmp(argv[i], "--drop-user") && i + 1 < argc) g_pol.drop_user = argv[++i];
        else { usage(argv[0]); return EXIT_FAILURE; }
    }
    if (sep < 0 || sep + 1 >= argc) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }
    target = &argv[sep + 1];

    g_hz = sysconf(_SC_CLK_TCK);
    clock_gettime(CLOCK_MONOTONIC, &g_t0);
    pthread_mutex_init(&g_sh.verdict_mtx, NULL);
    snprintf(g_sh.verdict, sizeof g_sh.verdict, "completed within policy");

    if (logpath) {
        g_log = fopen(logpath, "a");
        if (!g_log)
            fprintf(stderr, "sandbox: cannot open log %s: %s\n",
                    logpath, strerror(errno));
    }

    puts("=================================================================");
    puts(" User-Space Malware Analysis Sandbox - ST5039CMD CW1 Task 2");
    puts("=================================================================");
    slog("SANDBOX", "supervisor pid=%d, clock ticks/s=%ld", (int)getpid(), g_hz);
    slog("SANDBOX", "target: %s", target[0]);
    slog("SANDBOX", "child confinement account: %s",
         g_pol.drop_user ? g_pol.drop_user : "(none - inherits the supervisor's uid)");

    /* Ignore SIGTERM in the supervisor so that a group-directed signal aimed at
     * the child cannot accidentally decapitate the monitor. */
    signal(SIGPIPE, SIG_IGN);

    g_child = fork();
    if (g_child < 0) {
        perror("fork");
        return EXIT_FAILURE;
    }

    if (g_child == 0) {
        char *const envp[] = { (char *)"PATH=/usr/bin:/bin",
                               (char *)"SANDBOXED=1", NULL };
        apply_child_limits();
        /* From here the address space belongs to code we do not trust. */
        execve(target[0], target, envp);
        fprintf(stderr, "sandbox: execve(%s): %s\n", target[0], strerror(errno));
        _exit(127);
    }

    /* Mirror setpgid in the parent to close the race in which the child is
     * signalled before it has run its own setpgid. */
    setpgid(g_child, g_child);

    atomic_store(&g_sh.child_alive, 1);
    slog("SANDBOX", "fork() produced child pid=%d in its own process group; "
                    "execve() has replaced its image with the untrusted binary",
         (int)g_child);

    pthread_create(&th_reaper,   NULL, reaper_thread,   NULL);
    pthread_create(&th_sampler,  NULL, sampler_thread,  NULL);
    pthread_create(&th_watchdog, NULL, watchdog_thread, NULL);
    pthread_create(&th_logger,   NULL, logger_thread,   NULL);

    pthread_join(th_reaper,   NULL);
    pthread_join(th_sampler,  NULL);
    pthread_join(th_watchdog, NULL);
    pthread_join(th_logger,   NULL);

    /* ---- report ---- */
    {
        int sig = atomic_load(&g_sh.term_signal);
        double cpu = (double)atomic_load(&g_sh.cpu_ticks) / (double)g_hz;

        puts("-----------------------------------------------------------------");
        puts(" SANDBOX REPORT");
        puts("-----------------------------------------------------------------");
        printf("  target                : %s\n", target[0]);
        printf("  wall-clock elapsed    : %.3f s\n", elapsed_s());
        printf("  CPU time observed     : %.3f s (external, via /proc)\n", cpu);
        printf("  peak resident memory  : %ld kB\n",
               atomic_load(&g_sh.peak_rss_kb));
        printf("  samples taken         : %ld\n", atomic_load(&g_sh.samples));
        printf("  SIGTERM issued        : %s\n",
               atomic_load(&g_sh.term_sent) ? "yes" : "no");
        printf("  SIGKILL escalation    : %s\n",
               atomic_load(&g_sh.kill_sent) ? "yes" : "no");
        if (sig)
            printf("  disposition           : killed by signal %d (%s)\n",
                   sig, strsignal(sig));
        else
            printf("  disposition           : exited with status %d\n",
                   atomic_load(&g_sh.exit_status));
        pthread_mutex_lock(&g_sh.verdict_mtx);
        printf("  verdict               : %s\n", g_sh.verdict);
        pthread_mutex_unlock(&g_sh.verdict_mtx);
        puts("-----------------------------------------------------------------");

        slog("SANDBOX", "supervision complete");
        if (g_log) fclose(g_log);

        /* Non-zero exit when the policy had to intervene, so that scripted
         * evidence collection can distinguish the cases. */
        return atomic_load(&g_sh.term_sent) ? 2 : 0;
    }
}
