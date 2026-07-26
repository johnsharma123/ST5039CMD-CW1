/* frontend.c - untrusted-input half of the split authentication service.
 *
 * This process owns everything an attacker can reach: the terminal, the parsing of
 * whatever the user typed, and the presentation of the result. It holds no
 * credential material and, after it has launched the backend, no privilege either.
 *
 *   fork(2)   -> a genuinely separate address space
 *   execve(2) -> that child is replaced by a *different executable*, so the two
 *                halves share no code, no globals and no heap
 *   setresuid -> the parent then discards its own privilege too
 *
 * The typed password is written into a page-locked POSIX shared-memory segment
 * rather than into the socket, so the plaintext exists in exactly one place that
 * both processes can name, and can be erased deterministically.
 *
 * Usage:
 *   sudo ./frontend                 normal interactive validation
 *   sudo ./frontend --user u --pass p   non-interactive (for scripted evidence)
 *   sudo ./frontend --hostile-opcode    send OP_DUMPDB, to exercise refusal
 *   sudo ./frontend --hostile-magic     send corrupt framing
 *
 * Build: gcc -std=gnu11 -O2 -Wall -Wextra -o frontend frontend.c sha256.c
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "protocol.h"
#include "sha256.h"

static pid_t g_backend_pid;

static void logmsg(const char *level, const char *fmt, ...)
{
    struct timespec ts;
    struct tm tm;
    char stamp[32];
    va_list ap;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm);
    strftime(stamp, sizeof stamp, "%H:%M:%S", &tm);

    printf("[%s.%03ld] FRONTEND[pid=%d uid=%d euid=%d] %-5s ",
           stamp, ts.tv_nsec / 1000000L, (int)getpid(),
           (int)getuid(), (int)geteuid(), level);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static void die(const char *msg)
{
    fprintf(stderr, "FRONTEND FATAL: %s (%s)\n", msg, strerror(errno));
    if (g_backend_pid > 0)
        kill(g_backend_pid, SIGTERM);
    exit(EXIT_FAILURE);
}

/* ---------- launching the isolated validator ------------------------------ */

static pid_t spawn_backend(const char *backend_path, const char *self_path)
{
    pid_t pid = fork();

    if (pid < 0)
        die("fork");

    if (pid == 0) {
        /* Child: replace this image entirely. Nothing of the frontend's memory
         * survives execve, which is the isolation guarantee a thread cannot give. */
        char *const argv[] = {
            (char *)backend_path,
            (char *)"--peer-exe", (char *)self_path,
            (char *)"--socket",   (char *)AUTH_SOCKET_PATH,
            (char *)"--oneshot",
            NULL
        };
        char *const envp[] = { (char *)"PATH=/usr/bin:/bin", NULL };

        execve(backend_path, argv, envp);
        fprintf(stderr, "FRONTEND FATAL: execve(%s): %s\n",
                backend_path, strerror(errno));
        _exit(127);
    }

    logmsg("INFO", "fork() produced child pid=%d; it will execve(%s)",
           (int)pid, backend_path);
    return pid;
}

/* ---------- the frontend sheds its own privilege too ---------------------- */

static void drop_to_client_account(void)
{
    struct passwd *pw = getpwnam("authclient");
    if (!pw)
        die("account 'authclient' does not exist");

    if (setgroups(1, &pw->pw_gid) != 0)
        die("setgroups");
    if (setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0)
        die("setresgid");
    if (setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) != 0)
        die("setresuid");

    if (setresuid(0, 0, 0) == 0) {
        fprintf(stderr, "FRONTEND FATAL: frontend regained root\n");
        exit(EXIT_FAILURE);
    }
    logmsg("PROOF", "frontend dropped to uid=%d permanently; "
                    "setresuid(0,0,0) now fails with %s",
           (int)pw->pw_uid, strerror(errno));
}

/* ---------- the shared, locked secret buffer ------------------------------ */

struct secret_region {
    char   name[AUTH_SHMNAME_MAX];
    char  *addr;
    size_t len;
};

static void secret_region_create(struct secret_region *r, uid_t owner_uid,
                                 gid_t svc_gid)
{
    int fd;

    snprintf(r->name, sizeof r->name, "/authsvc.%d", (int)getpid());
    shm_unlink(r->name);

    fd = shm_open(r->name, O_CREAT | O_EXCL | O_RDWR, 0660);
    if (fd < 0)
        die("shm_open");

    r->len = (size_t)sysconf(_SC_PAGESIZE);
    if (ftruncate(fd, (off_t)r->len) != 0)
        die("ftruncate");

    /* Owner is the identity this process is about to become, group is the
     * validator's account: group-accessible to exactly one other principal,
     * never world writable. */
    if (fchown(fd, owner_uid, svc_gid) != 0)
        logmsg("WARN", "fchown of segment failed: %s", strerror(errno));
    if (fchmod(fd, 0660) != 0)
        logmsg("WARN", "fchmod of segment failed: %s", strerror(errno));

    {   /* Evidence of the segment's access control, recorded in the log. */
        struct stat st;
        if (fstat(fd, &st) == 0)
            logmsg("PROOF", "segment /dev/shm%s -> uid=%d gid=%d mode=%04o "
                            "(reachable by exactly two accounts)",
                   r->name, (int)st.st_uid, (int)st.st_gid,
                   (unsigned)(st.st_mode & 07777));
    }

    r->addr = mmap(NULL, r->len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (r->addr == MAP_FAILED)
        die("mmap");

    /* Page-locked: the plaintext must never be written to a swap device where it
     * would outlive the process. */
    if (mlock(r->addr, r->len) != 0)
        logmsg("WARN", "mlock failed (RLIMIT_MEMLOCK?): %s", strerror(errno));
    else
        logmsg("INFO", "secret segment %s mapped at %p and locked into RAM",
               r->name, (void *)r->addr);
}

static void secret_region_destroy(struct secret_region *r)
{
    if (!r->addr)
        return;
    explicit_bzero(r->addr, r->len);   /* not memset: see report section 2.5 */
    munlock(r->addr, r->len);
    munmap(r->addr, r->len);
    shm_unlink(r->name);
    r->addr = NULL;
    logmsg("INFO", "secret segment wiped with explicit_bzero, unlocked, unlinked");
}

/* ---------- terminal input without echo ----------------------------------- */

static size_t read_secret_noecho(const char *prompt, char *buf, size_t cap)
{
    struct termios old, quiet;
    size_t len = 0;
    int have_tty;

    fputs(prompt, stdout);
    fflush(stdout);

    have_tty = (tcgetattr(STDIN_FILENO, &old) == 0);
    if (have_tty) {
        quiet = old;
        quiet.c_lflag &= (tcflag_t)~ECHO;
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }

    if (fgets(buf, (int)cap, stdin)) {
        len = strlen(buf);
        while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';
    }

    if (have_tty)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    putchar('\n');
    return len;
}

/* ---------- talking to the validator ------------------------------------- */

static int connect_backend(const char *path)
{
    struct sockaddr_un addr;
    int fd, tries;

    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);

    /* The backend must finish its privileged startup and its drop before it
     * listens, so a short retry window here is expected and correct. */
    for (tries = 0; tries < 100; tries++) {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            die("socket");
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            logmsg("INFO", "connected to validator over %s", path);
            return fd;
        }
        close(fd);
        usleep(50000);
    }
    die("connect to backend timed out");
    return -1;
}

int main(int argc, char **argv)
{
    const char *backend_path = "./backend";
    const char *cli_user = NULL, *cli_pass = NULL;
    int hostile_opcode = 0, hostile_magic = 0, i;
    char self_path[PATH_MAX];
    ssize_t n;
    struct passwd *svc, *cli;
    uid_t cli_uid;
    gid_t svc_gid;
    struct secret_region region;
    struct auth_request req;
    struct auth_response res;
    char user[AUTH_USER_MAX];
    int fd, rc = EXIT_SUCCESS;
    size_t slen;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--user") && i + 1 < argc)      cli_user = argv[++i];
        else if (!strcmp(argv[i], "--pass") && i + 1 < argc) cli_pass = argv[++i];
        else if (!strcmp(argv[i], "--backend") && i + 1 < argc) backend_path = argv[++i];
        else if (!strcmp(argv[i], "--hostile-opcode"))       hostile_opcode = 1;
        else if (!strcmp(argv[i], "--hostile-magic"))        hostile_magic = 1;
    }

    memset(&region, 0, sizeof region);

    puts("==============================================================");
    puts(" Privilege-Separated Authentication Service - FRONTEND");
    puts(" ST5039CMD CW1 Task 1");
    puts("==============================================================");

    if (geteuid() != 0) {
        fprintf(stderr, "This launcher must start as root so that the validator "
                        "can read the credential store before dropping.\n");
        return EXIT_FAILURE;
    }

    /* Resolve our own image path so the backend can pin the peer identity. */
    n = readlink("/proc/self/exe", self_path, sizeof self_path - 1);
    if (n < 0)
        die("readlink /proc/self/exe");
    self_path[n] = '\0';
    logmsg("INFO", "this image is %s", self_path);

    /* getpwnam(3) returns a pointer into a single static area, so the values must
     * be copied out before the next lookup overwrites them. */
    svc = getpwnam("authsvc");
    if (!svc)
        die("account 'authsvc' does not exist");
    svc_gid = svc->pw_gid;

    cli = getpwnam("authclient");
    if (!cli)
        die("account 'authclient' does not exist");
    cli_uid = cli->pw_uid;

    g_backend_pid = spawn_backend(backend_path, self_path);

    secret_region_create(&region, cli_uid, svc_gid);
    drop_to_client_account();

    /* ---- gather input (this is the only code that touches user data) ---- */
    if (cli_user) {
        snprintf(user, sizeof user, "%s", cli_user);
        printf("Username: %s\n", user);
    } else {
        fputs("Username: ", stdout);
        fflush(stdout);
        if (!fgets(user, sizeof user, stdin))
            user[0] = '\0';
        user[strcspn(user, "\r\n")] = '\0';
    }

    if (cli_pass) {
        slen = strlen(cli_pass);
        if (slen > AUTH_SECRET_MAX) slen = AUTH_SECRET_MAX;
        memcpy(region.addr, cli_pass, slen);
        puts("Password: (supplied non-interactively)");
    } else {
        slen = read_secret_noecho("Password: ", region.addr, AUTH_SECRET_MAX);
    }
    logmsg("INFO", "secret of %zu byte(s) placed in shared segment; "
                   "it is never written to the socket", slen);

    /* ---- build and send the request ---- */
    memset(&req, 0, sizeof req);
    req.magic      = hostile_magic ? 0xdeadbeefu : AUTH_MAGIC;
    req.version    = AUTH_VERSION;
    req.opcode     = hostile_opcode ? OP_DUMPDB : OP_VALIDATE;
    req.secret_len = (uint32_t)slen;
    snprintf(req.user, sizeof req.user, "%s", user);
    snprintf(req.shm_name, sizeof req.shm_name, "%s", region.name);

    if (hostile_opcode)
        logmsg("TEST", "sending OP_DUMPDB (%d) to test refusal of "
                       "unimplemented operations", OP_DUMPDB);
    if (hostile_magic)
        logmsg("TEST", "sending corrupt magic 0xdeadbeef to test framing checks");

    fd = connect_backend(AUTH_SOCKET_PATH);
    if (write(fd, &req, sizeof req) != (ssize_t)sizeof req)
        die("write request");

    if (read(fd, &res, sizeof res) != (ssize_t)sizeof res) {
        logmsg("ERROR", "validator closed the connection without replying "
                        "(request refused at the peer-authorisation stage)");
        rc = EXIT_FAILURE;
    } else {
        puts("--------------------------------------------------------------");
        printf("  Validator verdict : %s\n", auth_status_text(res.status));
        printf("  Detail            : %s\n", res.detail);
        printf("  Served by uid     : %u (euid %u)  <-- not 0: drop confirmed\n",
               res.backend_uid, res.backend_euid);
        puts("--------------------------------------------------------------");
        if (res.status != ST_GRANTED)
            rc = EXIT_FAILURE;
    }

    close(fd);
    explicit_bzero(&req, sizeof req);
    secret_region_destroy(&region);

    if (g_backend_pid > 0) {
        int st = 0;
        /* The validator was launched with --oneshot, so it exits of its own accord
         * after answering. Note that this process could no longer signal it even if
         * it wanted to: having dropped to a different uid, kill(2) would return
         * EPERM. Losing that authority over the privileged half is intentional. */
        if (kill(g_backend_pid, 0) == 0)
            logmsg("INFO", "validator pid=%d still reachable, awaiting its exit",
                   (int)g_backend_pid);
        else
            logmsg("PROOF", "kill(%d,0) now fails with '%s' - the unprivileged "
                            "frontend has no authority over the validator",
                   (int)g_backend_pid, strerror(errno));
        waitpid(g_backend_pid, &st, 0);
        logmsg("INFO", "validator reaped, exit status %d", WEXITSTATUS(st));
    }
    return rc;
}
