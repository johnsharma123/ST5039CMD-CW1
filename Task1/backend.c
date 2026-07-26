/* backend.c - privileged validation server for the split authentication service.
 *
 * Lifecycle, in order:
 *   1. Confirm it was started with an effective uid of 0.
 *   2. Read the root-only credential file into resident, page-locked memory.
 *   3. Create the UNIX domain listening socket and hand its ownership to the
 *      service account, so that filesystem permissions gate reachability.
 *   4. Drop every privilege permanently via setgroups(2)/setresgid(2)/setresuid(2).
 *   5. Prove the drop is irreversible: re-acquisition must fail with EPERM and the
 *      credential file must no longer be openable.
 *   6. Only then begin accepting requests, authorising each peer with SO_PEERCRED.
 *
 * The ordering is the whole point: the capability to read the credential store is
 * consumed while it is still held, and is then discarded before any byte of
 * attacker-influenced input is parsed.
 *
 * Build: gcc -std=gnu11 -O2 -Wall -Wextra -o backend backend.c sha256.c
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "protocol.h"
#include "sha256.h"

#define MAX_USERS 64

struct cred_entry {
    char    user[AUTH_USER_MAX];
    uint8_t salt[AUTH_SALT_LEN];
    uint8_t digest[SHA256_DIGEST_LEN];
};

static struct cred_entry *g_creds;       /* page-locked credential table */
static size_t             g_cred_count;
static uid_t              g_expect_uid;  /* the only uid permitted to be a client */
static pid_t              g_expect_pid;  /* the launcher; the only sanctioned client */
static char               g_expect_exe[PATH_MAX];

/* ---------- logging -------------------------------------------------------- */

static void logmsg(const char *level, const char *fmt, ...)
{
    struct timespec ts;
    struct tm tm;
    char stamp[32];
    va_list ap;

    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm);
    strftime(stamp, sizeof stamp, "%H:%M:%S", &tm);

    fprintf(stderr, "[%s.%03ld] BACKEND[pid=%d uid=%d euid=%d] %-5s ",
            stamp, ts.tv_nsec / 1000000L, (int)getpid(),
            (int)getuid(), (int)geteuid(), level);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static void die(const char *fmt, ...)
{
    va_list ap;
    fputs("BACKEND FATAL: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, " (%s)\n", strerror(errno));
    exit(EXIT_FAILURE);
}

/* ---------- stage 2: consume the privilege while it is still held ---------- */

static void load_credentials(const char *path)
{
    FILE *f;
    char line[512];

    /* Only root can open this file (mode 0600, owner root). Doing so here, before
     * the drop, is precisely why the process needs privilege at all. */
    f = fopen(path, "r");
    if (!f)
        die("cannot open credential store %s", path);

    g_creds = calloc(MAX_USERS, sizeof *g_creds);
    if (!g_creds)
        die("calloc credential table");

    /* Keep the table out of swap so hashes cannot be recovered from a swap file. */
    if (mlock(g_creds, MAX_USERS * sizeof *g_creds) != 0)
        logmsg("WARN", "mlock of credential table failed: %s", strerror(errno));
    else
        logmsg("INFO", "credential table locked into RAM (%zu bytes, no swap)",
               MAX_USERS * sizeof *g_creds);

    while (fgets(line, sizeof line, f) && g_cred_count < MAX_USERS) {
        char *user, *salt_hex, *dig_hex, *nl;
        struct cred_entry *e;

        if (line[0] == '#' || line[0] == '\n')
            continue;
        if ((nl = strchr(line, '\n')))
            *nl = '\0';

        user     = strtok(line, ":");
        salt_hex = strtok(NULL, ":");
        dig_hex  = strtok(NULL, ":");
        if (!user || !salt_hex || !dig_hex)
            continue;

        e = &g_creds[g_cred_count];
        snprintf(e->user, sizeof e->user, "%s", user);
        if (hex_decode(salt_hex, e->salt, AUTH_SALT_LEN) != 0 ||
            hex_decode(dig_hex, e->digest, SHA256_DIGEST_LEN) != 0) {
            logmsg("WARN", "malformed record for '%s' ignored", user);
            continue;
        }
        g_cred_count++;
    }
    fclose(f);
    logmsg("INFO", "loaded %zu credential record(s) while euid=0", g_cred_count);
}

/* ---------- stage 3: listening socket, owned by the service account -------- */

static int create_listener(const char *path, const char *svc_user, gid_t client_gid)
{
    struct sockaddr_un addr;
    struct passwd *pw;
    int fd;

    if (mkdir(AUTH_RUN_DIR, 0755) != 0 && errno != EEXIST)
        die("mkdir %s", AUTH_RUN_DIR);

    unlink(path);

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        die("socket(AF_UNIX)");

    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
        die("bind %s", path);

    pw = getpwnam(svc_user);
    if (!pw)
        die("unknown service account '%s'", svc_user);

    /* owner = service account, group = the client group, mode 0660: an arbitrary
     * local user cannot even reach connect(2), let alone speak the protocol. */
    if (chown(path, pw->pw_uid, client_gid) != 0)
        die("chown %s", path);
    if (chmod(path, 0660) != 0)
        die("chmod %s", path);

    if (listen(fd, 8) != 0)
        die("listen");

    logmsg("INFO", "listening on %s (owner=%s gid=%d mode=0660)",
           path, svc_user, (int)client_gid);
    return fd;
}

/* ---------- stage 4: the irreversible drop -------------------------------- */

static void drop_privileges_permanently(const char *svc_user)
{
    struct passwd *pw = getpwnam(svc_user);
    if (!pw)
        die("unknown service account '%s'", svc_user);

    /* Refuse any future privilege gain through set-user-ID binaries or file
     * capabilities. This flag cannot be unset, so it also hardens every process
     * this one might later create. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        logmsg("WARN", "PR_SET_NO_NEW_PRIVS failed: %s", strerror(errno));
    else
        logmsg("INFO", "PR_SET_NO_NEW_PRIVS set - execve can never raise "
                       "privilege from here on");

    /* Supplementary groups first: they survive a uid change and would otherwise
     * silently retain access to anything group-readable by root's groups. */
    if (setgroups(0, NULL) != 0)
        die("setgroups(0) - cannot shed supplementary groups");

    /* gid before uid. Reversed, the process has already lost the privilege
     * required to change its gid and would keep gid 0. */
    if (setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0)
        die("setresgid(%d)", (int)pw->pw_gid);

    if (setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) != 0)
        die("setresuid(%d)", (int)pw->pw_uid);

    logmsg("INFO", "setresuid(%d,%d,%d) applied - real, effective and saved "
                   "uids are now identical",
           (int)pw->pw_uid, (int)pw->pw_uid, (int)pw->pw_uid);
}

/* ---------- stage 5: verify, do not assume -------------------------------- */

static void print_proc_status_ids(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];

    if (!f) {
        logmsg("WARN", "cannot read /proc/self/status");
        return;
    }
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
            !strncmp(line, "Groups:", 7) || !strncmp(line, "CapEff:", 7) ||
            !strncmp(line, "CapPrm:", 7) || !strncmp(line, "NoNewPrivs:", 11)) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            logmsg("PROOF", "/proc/self/status -> %s", line);
        }
    }
    fclose(f);
}

static int verify_drop(uid_t expect_uid)
{
    int ok = 1;
    int fd;

    if (getuid() != expect_uid || geteuid() != expect_uid) {
        logmsg("ERROR", "getuid()=%d geteuid()=%d, expected %d",
               (int)getuid(), (int)geteuid(), (int)expect_uid);
        ok = 0;
    } else {
        logmsg("PROOF", "getuid()=geteuid()=%d as intended", (int)expect_uid);
    }

    print_proc_status_ids();

    /* Irreversibility test 1: attempting to climb back must be refused. */
    if (setresuid(0, 0, 0) == 0) {
        logmsg("ERROR", "CRITICAL: regained uid 0 - the drop was reversible");
        ok = 0;
    } else {
        logmsg("PROOF", "setresuid(0,0,0) refused with errno=%d (%s) - "
                        "the saved-set uid no longer contains 0",
               errno, strerror(errno));
    }

    /* Irreversibility test 2: the resource that required privilege is now
     * unreachable through the filesystem, even though its contents are in RAM. */
    fd = open(AUTH_DB_PATH, O_RDONLY);
    if (fd >= 0) {
        logmsg("ERROR", "CRITICAL: credential store still openable after drop");
        close(fd);
        ok = 0;
    } else {
        logmsg("PROOF", "open(%s) refused with errno=%d (%s)",
               AUTH_DB_PATH, errno, strerror(errno));
    }
    return ok;
}

/* ---------- stage 6: peer authorisation and request service --------------- */

static int read_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n == 0) return -1;
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        p += n; len -= (size_t)n;
    }
    return 0;
}

static void reply(int fd, uint16_t status, const char *detail)
{
    struct auth_response r;
    memset(&r, 0, sizeof r);
    r.magic        = AUTH_MAGIC;
    r.version      = AUTH_VERSION;
    r.status       = status;
    r.backend_uid  = (uint32_t)getuid();
    r.backend_euid = (uint32_t)geteuid();
    snprintf(r.detail, sizeof r.detail, "%s", detail);
    (void)!write(fd, &r, sizeof r);
}

/* SO_PEERCRED gives the pid/uid/gid the kernel recorded at connect(2) time. The
 * client cannot forge these values; they are not part of the message. */
static int authorise_peer(int fd, struct ucred *out)
{
    struct ucred cr;
    socklen_t len = sizeof cr;
    char link[64], real[PATH_MAX];
    ssize_t n;

    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) != 0) {
        logmsg("ERROR", "SO_PEERCRED unavailable: %s", strerror(errno));
        return 0;
    }
    *out = cr;
    logmsg("INFO", "peer credentials from kernel: pid=%d uid=%d gid=%d",
           (int)cr.pid, (int)cr.uid, (int)cr.gid);

    /* Tier 1 - identity by user. Refuses any local account other than the one the
     * frontend runs as, including root: being powerful is not the same as being
     * authorised, and this service has exactly one legitimate client identity. */
    if (cr.uid != g_expect_uid) {
        logmsg("DENY", "tier 1 failed: peer uid %d is not the sanctioned client "
                       "uid %d", (int)cr.uid, (int)g_expect_uid);
        return 0;
    }
    logmsg("INFO", "tier 1 passed: peer uid %d matches sanctioned client",
           (int)cr.uid);

    /* Tier 2 - identity by process. This validator exists only to serve the
     * process that launched it, so any other pid is refused even when it runs
     * under the correct account. The pid comes from the kernel's record of
     * connect(2), so it cannot be spoofed in the message. */
    if (cr.pid != g_expect_pid) {
        logmsg("DENY", "tier 2 failed: peer pid %d is not the launching process "
                       "%d", (int)cr.pid, (int)g_expect_pid);
        return 0;
    }
    logmsg("INFO", "tier 2 passed: peer pid %d is the launching process",
           (int)cr.pid);

    /* Tier 3 - identity by executable image, best effort. Resolving another
     * process's /proc/<pid>/exe requires PTRACE_MODE_READ, which this process no
     * longer satisfies: it runs as a different user and holds no capabilities.
     * The check is therefore unavailable *as a direct consequence of having
     * dropped privilege* - a real and instructive tension, discussed in the
     * report. Tiers 1 and 2 remain authoritative. */
    snprintf(link, sizeof link, "/proc/%d/exe", (int)cr.pid);
    n = readlink(link, real, sizeof real - 1);
    if (n < 0) {
        logmsg("INFO", "tier 3 unavailable: readlink(%s) gave '%s' - the "
                       "validator lacks CAP_SYS_PTRACE after dropping, so image "
                       "verification is skipped by design", link, strerror(errno));
        return 1;
    }
    real[n] = '\0';
    if (strcmp(real, g_expect_exe) != 0) {
        logmsg("DENY", "tier 3 failed: peer image '%s' is not the sanctioned "
                       "frontend '%s'", real, g_expect_exe);
        return 0;
    }
    logmsg("INFO", "tier 3 passed: peer image verified as %s", real);
    return 1;
}

static void service_connection(int fd)
{
    struct auth_request req;
    struct ucred cr;
    char *region = NULL;
    int shm_fd = -1;
    size_t map_len = 0;
    uint8_t candidate[SHA256_DIGEST_LEN];
    size_t i;
    int granted = 0;

    if (!authorise_peer(fd, &cr)) {
        reply(fd, ST_UNAUTH_PEER, "peer failed kernel credential check");
        return;
    }

    if (read_exact(fd, &req, sizeof req) != 0) {
        logmsg("DENY", "short or truncated request");
        reply(fd, ST_MALFORMED, "truncated request");
        return;
    }

    /* Structural validation before anything is trusted. */
    if (req.magic != AUTH_MAGIC || req.version != AUTH_VERSION) {
        logmsg("DENY", "bad framing: magic=0x%08x version=%u",
               req.magic, (unsigned)req.version);
        reply(fd, ST_MALFORMED, "bad magic or version");
        return;
    }
    if (req.opcode != OP_VALIDATE) {
        logmsg("DENY", "opcode %u refused - this service only validates",
               (unsigned)req.opcode);
        reply(fd, ST_BAD_OPCODE, "only OP_VALIDATE is implemented");
        return;
    }
    if (req.secret_len == 0 || req.secret_len > AUTH_SECRET_MAX) {
        logmsg("DENY", "implausible secret_len=%u", req.secret_len);
        reply(fd, ST_MALFORMED, "secret length out of range");
        return;
    }
    req.user[AUTH_USER_MAX - 1]        = '\0';
    req.shm_name[AUTH_SHMNAME_MAX - 1] = '\0';
    if (req.shm_name[0] != '/') {
        reply(fd, ST_MALFORMED, "shared segment name must be absolute");
        return;
    }

    logmsg("INFO", "OP_VALIDATE user='%s' via segment %s (%u bytes)",
           req.user, req.shm_name, req.secret_len);

    /* The secret is collected from shared memory, not from the socket. */
    shm_fd = shm_open(req.shm_name, O_RDWR, 0);
    if (shm_fd < 0) {
        logmsg("ERROR", "shm_open(%s): %s", req.shm_name, strerror(errno));
        reply(fd, ST_INTERNAL, "cannot map credential segment");
        return;
    }
    map_len = (size_t)sysconf(_SC_PAGESIZE);
    region = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    close(shm_fd);
    if (region == MAP_FAILED) {
        logmsg("ERROR", "mmap shared segment: %s", strerror(errno));
        reply(fd, ST_INTERNAL, "cannot map credential segment");
        return;
    }
    if (mlock(region, map_len) != 0)
        logmsg("WARN", "mlock of shared segment failed: %s", strerror(errno));

    for (i = 0; i < g_cred_count; i++) {
        if (strcmp(g_creds[i].user, req.user) != 0)
            continue;
        auth_kdf(region, req.secret_len, g_creds[i].salt,
                 AUTH_KDF_ROUNDS, candidate);
        granted = (ct_memcmp(candidate, g_creds[i].digest,
                             SHA256_DIGEST_LEN) == 0);
        break;
    }

    /* Wipe before replying, so the window in which plaintext exists is minimal.
     * explicit_bzero is used precisely because the compiler may not remove it. */
    explicit_bzero(region, map_len);
    explicit_bzero(candidate, sizeof candidate);
    munmap(region, map_len);
    logmsg("INFO", "shared segment wiped with explicit_bzero and unmapped");

    if (granted) {
        logmsg("GRANT", "user '%s' authenticated", req.user);
        reply(fd, ST_GRANTED, "credential accepted");
    } else {
        logmsg("DENY", "user '%s' rejected", req.user);
        reply(fd, ST_DENIED, "credential rejected");
    }
    explicit_bzero(&req, sizeof req);
}

/* ---------- entry point --------------------------------------------------- */

int main(int argc, char **argv)
{
    const char *svc_user = "authsvc";
    const char *sock = AUTH_SOCKET_PATH;
    struct passwd *svc, *cli;
    uid_t svc_uid;
    gid_t cli_gid;
    const char *cli_user = "authclient";
    int lfd, i, oneshot = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--peer-exe") && i + 1 < argc)
            snprintf(g_expect_exe, sizeof g_expect_exe, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--socket") && i + 1 < argc)
            sock = argv[++i];
        else if (!strcmp(argv[i], "--oneshot"))
            oneshot = 1;
    }
    if (g_expect_exe[0] == '\0') {
        fprintf(stderr, "usage: %s --peer-exe <abs path to frontend> "
                        "[--socket <path>]\n", argv[0]);
        return EXIT_FAILURE;
    }

    /* Recorded before anything else: the launcher is the only sanctioned client. */
    g_expect_pid = getppid();

    logmsg("INFO", "started; argv[0]=%s, launching process is pid=%d",
           argv[0], (int)g_expect_pid);

    /* Stage 1 */
    if (geteuid() != 0) {
        logmsg("ERROR", "must start with euid 0 to read %s", AUTH_DB_PATH);
        return EXIT_FAILURE;
    }
    logmsg("INFO", "stage 1 ok: euid=0, privileged startup confirmed");

    /* getpwnam(3) hands back a pointer into one static buffer that the next call
     * overwrites, so each result is copied out immediately. */
    svc = getpwnam(svc_user);
    if (!svc)
        die("service account '%s' must exist", svc_user);
    svc_uid = svc->pw_uid;

    cli = getpwnam(cli_user);
    if (!cli)
        die("client account '%s' must exist", cli_user);
    g_expect_uid = cli->pw_uid;
    cli_gid = cli->pw_gid;

    /* Stage 2 and 3 while still privileged */
    load_credentials(AUTH_DB_PATH);
    lfd = create_listener(sock, svc_user, cli_gid);

    /* Stage 4 and 5 */
    drop_privileges_permanently(svc_user);
    if (!verify_drop(svc_uid)) {
        logmsg("ERROR", "refusing to serve: privilege drop could not be verified");
        return EXIT_FAILURE;
    }
    logmsg("INFO", "privilege drop verified; entering service loop unprivileged");

    /* Stage 6 */
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            logmsg("ERROR", "accept: %s", strerror(errno));
            break;
        }
        service_connection(cfd);
        close(cfd);
        if (oneshot) {
            logmsg("INFO", "--oneshot: request served, shutting down");
            break;
        }
    }

    close(lfd);
    return EXIT_SUCCESS;
}
