/* protocol.h - wire contract between the unprivileged frontend and the
 * privilege-dropping backend of the split authentication service.
 *
 * Design note: the plaintext secret never appears in this structure. The frontend
 * places it in a locked POSIX shared-memory segment and transmits only the segment
 * name and length, so the credential is never copied into socket buffers held by
 * the kernel on behalf of both processes.
 *
 * ST5039CMD Programming and Operating Systems - Coursework CW1, Task 1.
 */
#ifndef AUTH_PROTOCOL_H
#define AUTH_PROTOCOL_H

#include <stdint.h>

#define AUTH_RUN_DIR      "/run/authsvc"
#define AUTH_SOCKET_PATH  "/run/authsvc/auth.sock"
#define AUTH_DB_PATH      "/etc/authsvc/authdb"

#define AUTH_MAGIC        0x41555448u   /* 'A''U''T''H' */
#define AUTH_VERSION      1u

#define AUTH_USER_MAX     32
#define AUTH_SHMNAME_MAX  64
#define AUTH_SECRET_MAX   256
#define AUTH_DETAIL_MAX   112

/* Opcodes. OP_VALIDATE is the only operation the backend implements; every other
 * value is refused, which is what makes the refusal path testable. */
enum auth_opcode {
    OP_VALIDATE = 1,
    OP_PING     = 2,
    OP_SHUTDOWN = 3,   /* never implemented - used as a hostile opcode in testing */
    OP_DUMPDB   = 4    /* never implemented - models a credential-exfiltration attempt */
};

enum auth_status {
    ST_GRANTED      = 0,
    ST_DENIED       = 1,
    ST_MALFORMED    = 2,
    ST_UNAUTH_PEER  = 3,
    ST_BAD_OPCODE   = 4,
    ST_INTERNAL     = 5
};

struct auth_request {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    uint32_t secret_len;                     /* bytes of secret inside the segment */
    char     user[AUTH_USER_MAX];
    char     shm_name[AUTH_SHMNAME_MAX];     /* POSIX name, e.g. "/authsvc.1234" */
};

struct auth_response {
    uint32_t magic;
    uint16_t version;
    uint16_t status;
    uint32_t backend_uid;    /* real uid of the server at the moment of service */
    uint32_t backend_euid;   /* effective uid - evidence the drop is in force */
    char     detail[AUTH_DETAIL_MAX];
};

static inline const char *auth_status_text(uint16_t s)
{
    switch (s) {
    case ST_GRANTED:     return "GRANTED";
    case ST_DENIED:      return "DENIED";
    case ST_MALFORMED:   return "MALFORMED_REQUEST";
    case ST_UNAUTH_PEER: return "UNAUTHORISED_PEER";
    case ST_BAD_OPCODE:  return "UNSUPPORTED_OPCODE";
    default:             return "INTERNAL_ERROR";
    }
}

#endif /* AUTH_PROTOCOL_H */
