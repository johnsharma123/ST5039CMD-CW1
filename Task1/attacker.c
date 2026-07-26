/* attacker.c - an unsanctioned local process attempting to use the validator.
 *
 * This is the control experiment. It speaks the protocol perfectly, so if the
 * request is refused it can only be because the operating system, not the message
 * content, identified the sender. Run it under several identities:
 *
 *   sudo ./attacker                       as root: DAC is bypassed, but the
 *                                         kernel-reported uid is still wrong
 *   sudo runuser -u authclient -- ./attacker   correct uid, wrong executable image
 *   ./attacker                            ordinary user: refused at connect(2)
 *
 * Build: gcc -std=gnu11 -O2 -Wall -Wextra -o attacker attacker.c
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "protocol.h"

int main(int argc, char **argv)
{
    const char *guess = (argc > 1) ? argv[1] : "password123";
    const char *target_user = (argc > 2) ? argv[2] : "alice";
    struct sockaddr_un addr;
    struct auth_request req;
    struct auth_response res;
    char shm[AUTH_SHMNAME_MAX];
    char *region;
    size_t len, glen;
    int fd, sfd;
    ssize_t n;

    printf("=== ATTACKER pid=%d uid=%d euid=%d ===\n",
           (int)getpid(), (int)getuid(), (int)geteuid());
    printf("Attempting to have the privileged validator test '%s' for user '%s'\n",
           guess, target_user);

    snprintf(shm, sizeof shm, "/authsvc.atk.%d", (int)getpid());
    shm_unlink(shm);
    sfd = shm_open(shm, O_CREAT | O_EXCL | O_RDWR, 0666);
    if (sfd < 0) {
        fprintf(stderr, "attacker: shm_open: %s\n", strerror(errno));
        return 1;
    }
    len = (size_t)sysconf(_SC_PAGESIZE);
    if (ftruncate(sfd, (off_t)len) != 0) {
        fprintf(stderr, "attacker: ftruncate: %s\n", strerror(errno));
        return 1;
    }
    region = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    close(sfd);
    if (region == MAP_FAILED) {
        fprintf(stderr, "attacker: mmap: %s\n", strerror(errno));
        return 1;
    }
    glen = strlen(guess);
    memcpy(region, guess, glen);

    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", AUTH_SOCKET_PATH);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "attacker: socket: %s\n", strerror(errno));
        return 1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        printf("RESULT: blocked at connect(2): %s\n", strerror(errno));
        printf("        Discretionary access control on the socket inode stopped\n"
               "        this process before a single protocol byte was sent.\n");
        shm_unlink(shm);
        return 2;
    }
    printf("connect(2) succeeded - now relying on the backend's peer check\n");

    memset(&req, 0, sizeof req);
    req.magic      = AUTH_MAGIC;          /* framing is deliberately valid */
    req.version    = AUTH_VERSION;
    req.opcode     = OP_VALIDATE;
    req.secret_len = (uint32_t)glen;
    snprintf(req.user, sizeof req.user, "%s", target_user);
    snprintf(req.shm_name, sizeof req.shm_name, "%s", shm);

    if (write(fd, &req, sizeof req) != (ssize_t)sizeof req) {
        fprintf(stderr, "attacker: write: %s\n", strerror(errno));
        return 1;
    }

    n = read(fd, &res, sizeof res);
    if (n == 0) {
        printf("RESULT: the validator closed the connection without a reply.\n");
    } else if (n == (ssize_t)sizeof res) {
        printf("RESULT: status=%s detail='%s' (served by uid %u)\n",
               auth_status_text(res.status), res.detail, res.backend_euid);
        if (res.status == ST_UNAUTH_PEER)
            printf("        Refused on identity, not on content: the message was\n"
                   "        well formed, so SO_PEERCRED is what rejected it.\n");
    } else {
        printf("RESULT: short read (%zd bytes)\n", n);
    }

    close(fd);
    munmap(region, len);
    shm_unlink(shm);
    return 0;
}
