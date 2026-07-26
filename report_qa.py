# report_qa.py - the investigation questions. Each one is presented as:
#
#   the question, a short explanation, the code that implements the answer, and a
#   screenshot of that code actually running on the Kali host.
#
# The code regions are extracted from the real source files at build time, and the
# screenshots in screenshots_q/ were captured one per question by
# capture_question_shots.ps1, so nothing here can drift from what was executed.
import os as _os

SHOTQ = _os.path.join(BASE, "screenshots_q")


def qa_full(n, question, explanation, code, shot, shotcap):
    """code = (dir, filename, start_marker, end_marker, listing_caption)"""
    rich([("Q%d. " % n, dict(bold=True)), (question, dict(bold=True))],
         align='justify', space_after=3)
    p(explanation, space_after=6)

    d, fname, start, end, cap = code
    code_excerpt(_os.path.join(d, fname), start, end, cap)

    figure(_os.path.join(SHOTQ, shot), shotcap, width=6.35)


# ============================================================ Task 1 ==========

def task1_questions():
    p("Each question below is answered in four parts: the question, a short "
      "explanation, the code that implements the answer, and a screenshot of that "
      "code running on the Kali host. Every screenshot shows the command that was "
      "typed and the output it produced.", space_after=10, italic=True)

    qa_full(1,
        "Why is it considered insecure for a single process to receive user input "
        "and access sensitive authentication data on a Linux system?",
        "The kernel's protection boundary is the process, not the function, so one "
        "address space holding both the parser and the credentials means any "
        "overflow reads them. Splitting the work leaves the input-facing half as "
        "uid 997, owning nothing.",
        (T1, "frontend.c", 'static void drop_to_client_account', 'die("setresuid");',
         "frontend.c — the input-handling half sheds its own privilege, so a defect "
         "in the code that parses user input yields uid 997"),
        "q_t1_01.png",
        "Q1 evidence: the two halves run as different unprivileged users, and the "
        "verdict records that validation was served by uid 999, never by root.")

    qa_full(2,
        "How can the principle of least privilege be enforced at the operating "
        "system level using multiple processes rather than threads?",
        "Uid, gid and capabilities are process attributes that threads share, so a "
        "thread cannot hold less privilege than its siblings. fork(2) followed by "
        "execve(2) creates a genuinely separate address space running a different "
        "executable image.",
        (T1, "frontend.c", '    if (pid == 0) {', '        _exit(127);',
         "frontend.c — execve(2) replaces the child image entirely, which is the "
         "boundary a thread cannot provide"),
        "q_t1_02.png",
        "Q2 evidence: /proc confirms the validator is a distinct executable with "
        "its own uid, and the unprivileged frontend cannot even signal it.")

    qa_full(3,
        "What risks remain if privilege dropping is incorrectly implemented?",
        "The failures are silent. seteuid(2) leaves 0 in the saved-set uid so the "
        "process can climb back, omitting setgroups(2) retains root's groups, and "
        "reversing gid and uid keeps gid 0. Verification is therefore mandatory.",
        (T1, "backend.c", '/* Irreversibility test 1',
         'AUTH_DB_PATH, errno, strerror(errno));',
         "backend.c — two deliberate negative tests; if either succeeds the "
         "process refuses to serve at all"),
        "q_t1_03.png",
        "Q3 evidence: regaining uid 0 is refused with EPERM and the credential "
        "file is refused with EACCES, so the drop is confirmed rather than assumed.")

    qa_full(4,
        "How can two independent processes securely exchange authentication "
        "requests and results without exposing sensitive data to unauthorised "
        "processes?",
        "By keeping the secret out of the channel entirely. The request structure "
        "carries only a username, a segment name and a length; the password itself "
        "lives in a page-locked shared segment reachable by exactly two accounts.",
        (T1, "protocol.h", 'struct auth_request {', '};',
         "protocol.h — the wire structure has no field for the password, by design"),
        "q_t1_04.png",
        "Q4 evidence: the segment is created mode 0660 for two accounts, the socket "
        "is mode 0660, and the log states the secret is never written to the socket.")

    qa_full(5,
        "Why are UNIX domain sockets preferable to network sockets for local "
        "privileged communication?",
        "A UNIX socket never leaves the kernel and is an inode, so file permissions "
        "gate it, and the kernel reports the peer's real pid and uid through "
        "SO_PEERCRED. A TCP socket carries only an address, which can be spoofed.",
        (T1, "backend.c", 'if (chown(path, pw->pw_uid, client_gid) != 0)',
         'die("chmod %s", path);',
         "backend.c — the socket is an inode, so ownership and mode decide who can "
         "reach it before any protocol runs"),
        "q_t1_05.png",
        "Q5 evidence: an ordinary local user is refused at connect(2) by file "
        "permissions, and the kernel supplies the peer credentials the backend "
        "then checks.")

    qa_full(6,
        "What operating system mechanisms allow controlled sharing of data between "
        "processes without violating isolation?",
        "Shared memory through shm_open(3) and mmap(2), pipes, sockets and "
        "descriptor passing. Sharing stays controlled because it is explicit and "
        "narrow: a named segment carries owner, group and mode like any file, so "
        "the reachable set is enumerable.",
        (T1, "frontend.c", 'fd = shm_open(r->name, O_CREAT', 'die("mmap");',
         "frontend.c — one page, owned by the client account, group-readable only "
         "by the validator, and pinned into RAM"),
        "q_t1_06.png",
        "Q6 evidence: the segment's owner, group and mode are recorded at creation, "
        "and both it and the credential table are locked out of swap.")

    qa_full(7,
        "How can a process permanently relinquish root privileges after startup, "
        "and why must this be irreversible?",
        "By calling setgroups(2), setresgid(2) and setresuid(2) with identical real, "
        "effective and saved identifiers. If 0 remains in the saved set an attacker "
        "achieving code execution simply calls seteuid(0) and the separation becomes "
        "decoration.",
        (T1, "backend.c", 'if (setgroups(0, NULL) != 0)',
         'die("setresuid(%d)", (int)pw->pw_uid);',
         "backend.c — groups first, then gid, then uid; reversing the order would "
         "leave no authority to change the gid"),
        "q_t1_07.png",
        "Q7 evidence: the kernel's own syscall trace, showing each drop succeeding "
        "and every subsequent attempt to regain uid 0 refused with EPERM.")

    qa_full(8,
        "What observable system indicators can be used to verify that privilege "
        "dropping has succeeded?",
        "All four fields of the Uid and Gid lines must show the new value, the "
        "capability sets must be empty, and the supplementary group list must be "
        "empty. VmLck confirms separately that the credential table is pinned out "
        "of swap.",
        (T1, "backend.c", 'static void print_proc_status_ids', '    fclose(f);',
         "backend.c — the validator reads its own state back from /proc rather "
         "than trusting its own variables"),
        "q_t1_08.png",
        "Q8 evidence: /proc/<pid>/status read externally, showing identical uids, "
        "empty capability sets, NoNewPrivs set and non-zero locked memory.")

    qa_full(9,
        "How would an attacker benefit if a process unintentionally retained "
        "elevated privileges?",
        "Every later defect inherits that privilege. Task 2 measured this directly: "
        "under an identical resource policy the same probe read the system password "
        "file as root, and was refused everywhere once its identity was confined "
        "(CWE-250).",
        (T2, "sandbox.c", 'if (g_pol.drop_user && geteuid() == 0) {',
         '            _exit(126);',
         "sandbox.c — confining the child's identity before execve is what turns "
         "resource control into containment"),
        "q_t1_09.png",
        "Q9 evidence: the same binary under the same policy. As root it reads "
        "/etc/shadow and the Task 1 credential store; confined, every read is "
        "refused.")

    qa_full(10,
        "Why is clearing sensitive data from memory a security requirement even "
        "after authentication is complete?",
        "Freeing memory does not erase it. A password left in a freed buffer can "
        "reach a core dump, a swap file, a later disclosure bug reading "
        "uninitialised heap, or /proc/<pid>/mem, so both processes wipe the page "
        "and mlock(2) keeps it unswappable.",
        (T1, "frontend.c", 'explicit_bzero(r->addr, r->len);', 'shm_unlink(r->name);',
         "frontend.c — the segment is wiped, unlocked and unlinked as soon as the "
         "verdict is known"),
        "q_t1_10.png",
        "Q10 evidence: both processes report wiping the shared segment with "
        "explicit_bzero, and the pages were locked so they never reached swap.")

    qa_full(11,
        "Why can standard memory clearing functions be unreliable according to the "
        "C language memory model?",
        "The standard permits any transformation preserving observable behaviour, "
        "and zeroing an object whose lifetime is ending is not observable, so the "
        "store may be deleted as dead code. At -O2 it is. This is CWE-14.",
        (T1, "wipe_demo.c", 'void naive_wipe', 'memset(buf, 0, sizeof buf);',
         "wipe_demo.c — the source clearly ends with memset; the question is "
         "whether the compiler keeps it"),
        "q_t1_11.png",
        "Q11 evidence: at -O2 the only calls emitted in naive_wipe() are snprintf "
        "and the consumer. The memset has been removed entirely.")

    qa_full(12,
        "How does the use of explicit memory primitives mitigate this risk?",
        "explicit_bzero(3) guarantees the write is performed and survives dead-store "
        "elimination. Compiled at the same optimisation level from an otherwise "
        "identical function, the wipe is emitted as a real call; a volatile-qualified "
        "pointer is the portable fallback.",
        (T1, "wipe_demo.c", 'void explicit_wipe', 'explicit_bzero(buf, sizeof buf);',
         "wipe_demo.c — identical to the previous function except for its final "
         "statement"),
        "q_t1_12.png",
        "Q12 evidence: the same object file, same optimisation level. explicit_bzero "
        "appears as a real call, so the wipe survives.")


# ============================================================ Task 2 ==========

def task2_questions():
    p("As in Section 2.4, each question is followed by a short explanation, the "
      "code that implements it, and a screenshot of that code running.",
      space_after=10, italic=True)

    qa_full(1,
        "Why is process-level isolation preferred over in-process containment for "
        "executing untrusted binaries?",
        "In-process containment asks untrusted code to respect a boundary it can "
        "corrupt. Process isolation moves that boundary into the kernel: the child "
        "is a separate process in its own group, and the supervisor holds all the "
        "descriptors, timers and signalling authority.",
        (T2, "sandbox.c", '    g_child = fork();', 'setpgid(g_child, g_child);',
         "sandbox.c — the child is forked, limited, execve'd and placed in its own "
         "process group before it runs a single instruction of untrusted code"),
        "q_t2_01.png",
        "Q1 evidence: the child is created in its own process group and observed "
        "from outside, and the benign case completes with no intervention at all.")

    qa_full(2,
        "How does the parent-child process model support monitoring and enforcement "
        "of execution policies?",
        "The parent sets limits and identity before execve, can signal the whole "
        "process group, and obtains the authoritative disposition from waitpid(2). "
        "That last point is what distinguishes a voluntary exit from a killing.",
        (T2, "sandbox.c", '    do {', 'atomic_store(&g_sh.reaped, 1);',
         "sandbox.c — a dedicated thread blocks in waitpid(2) so the true exit "
         "status is captured exactly once"),
        "q_t2_02.png",
        "Q2 evidence: the reaper blocks in waitpid(2) and reports termination by "
        "signal 9, which the child could not have reported about itself.")

    qa_full(3,
        "What security assumptions change when untrusted code is executed via "
        "execve()?",
        "Assumptions resting on known code become void, since the address space is "
        "replaced by an image never inspected. Only pid, process group, resource "
        "limits, descriptors and credentials cross execve, so every guarantee must "
        "be established beforehand.",
        (T2, "sandbox.c", 'char *const envp[] = { (char *)"PATH=/usr/bin:/bin",',
         '        _exit(127);',
         "sandbox.c — after execve the address space belongs to code the supervisor "
         "has not seen, so only a minimal environment is handed over"),
        "q_t2_03.png",
        "Q3 evidence: the untrusted image runs with the environment and identity "
        "chosen before execve, and every probe it makes is refused.")

    qa_full(4,
        "How can CPU usage and execution time be measured externally by a "
        "supervising process?",
        "By summing the utime and stime fields of /proc/<pid>/stat and dividing by "
        "the clock tick. The scheduler maintains those counters, so the figure is "
        "the kernel's accounting rather than anything the child reports.",
        (T2, "sandbox.c", "    p = strrchr(buf, ')');", '    *threads   = num_threads;',
         "sandbox.c — parsed backwards from the last parenthesis, because the "
         "process name is attacker-controlled and may contain spaces"),
        "q_t2_04.png",
        "Q4 evidence: 1.05 s of CPU measured externally against a 1.00 s policy, "
        "alongside an independently measured wall-clock figure.")

    qa_full(5,
        "Why must time based enforcement be independent of the monitored process's "
        "cooperation?",
        "Because a target that must consent can withhold consent. An alarm it may "
        "cancel or a figure it may falsify is advisory only. The watchdog measures "
        "on its own thread using its own monotonic clock.",
        (T2, "sandbox.c",
         'if (g_pol.wall_limit_s > 0 && wall > g_pol.wall_limit_s) {',
         '            break;',
         "sandbox.c — the deadline is compared against the supervisor's own clock, "
         "with no involvement from the child"),
        "q_t2_05.png",
        "Q5 evidence: the deadline was enforced while the target had consumed "
        "0.000 s of CPU and was sitting in pause(2), so nothing depended on it.")

    qa_full(6,
        "What role do signals play in enforcing termination policies?",
        "They provide graduated compulsion. SIGTERM is a request a well-behaved "
        "program may honour by exiting cleanly. SIGKILL cannot be caught, blocked "
        "or ignored, so it is the guarantee that backs the request.",
        (T2, "sandbox.c", '    kill(-g_child, SIGTERM);', '        kill(-g_child, SIGKILL);',
         "sandbox.c — SIGTERM first, a grace period, then SIGKILL, all sent to the "
         "negated pgid so descendants die with the child"),
        "q_t2_06.png",
        "Q6 evidence: the target catches SIGTERM and states that it is ignoring it, "
        "so the watchdog escalates and SIGKILL ends it.")

    qa_full(7,
        "Why is concurrency required in a sandbox monitoring system?",
        "Because the operations block at different times and must not block each "
        "other: waitpid(2) has to block for an accurate status while sampling "
        "continues and the deadline stays enforceable.",
        (T2, "sandbox.c", 'pthread_create(&th_reaper,', 'pthread_join(th_logger,   NULL);',
         "sandbox.c — four workers alongside the main thread, so observation "
         "continues while the reaper is blocked"),
        "q_t2_07.png",
        "Q7 evidence: the kernel reports five threads in the supervisor while it is "
        "actively monitoring a target.")

    qa_full(8,
        "How can shared state between monitoring threads introduce subtle race "
        "conditions?",
        "The dangerous cases are not obviously concurrent. A counter incremented "
        "from two threads loses updates, and a watchdog preempted between testing a "
        "flag and acting on it escalates twice, leaving the recorded verdict "
        "dependent on which thread wrote last.",
        (T2, "sandbox.c", 'struct shared {', '};',
         "sandbox.c — every cross-thread field is atomic, and the verdict string is "
         "additionally protected by a mutex"),
        "q_t2_08.png",
        "Q8 evidence: the same workload on two counters. The non-atomic one loses "
        "over four hundred thousand updates.")

    qa_full(9,
        "Why does the C language memory model require atomic operations rather than "
        "volatile variables for synchronisation?",
        "volatile forces a re-read but an increment is still load, add, store, so "
        "threads interleave between those steps. It provides neither atomicity nor "
        "ordering against other objects, whereas C11 atomics provide both.",
        (T2, "sandbox.c", 'static void *race_worker', '    return NULL;',
         "sandbox.c — the two counters are incremented the same number of times by "
         "the same threads; only one of them is atomic"),
        "q_t2_09.png",
        "Q9 evidence: 800,000 increments expected. The atomic counter reaches it "
        "exactly; the volatile counter loses 444,247 updates.")

    qa_full(10,
        "How could timing channels or side effects be used to bypass sandbox "
        "restrictions?",
        "A sample can detect observation, and fixed-period sampling leaves blind "
        "gaps between samples. A target engineered to exploit that window would "
        "stay under the ceiling entirely, and one that simply waits outlasts the "
        "analyst.",
        (T2, "sandbox.c", 'peak = atomic_load(&g_sh.peak_rss_kb);',
         'msleep(g_pol.sample_ms);',
         "sandbox.c — the sampling period is a fixed interval, and anything "
         "happening between two samples is not observed"),
        "q_t2_10.png",
        "Q10 evidence: the sampling gap made visible. The CPU budget was breached "
        "at 1.05 s against a 1.00 s policy because nothing was seen in between.")

    qa_full(11,
        "Why is understanding these limitations critical in real world malware "
        "analysis?",
        "Because a sandbox evidences what a sample did once under one "
        "configuration, not what it can do, and treating a clean report as a "
        "verdict is the real risk. The run below is the clearest illustration this "
        "coursework produced.",
        (T2, "sandbox.c", 'rl.rlim_cur = rl.rlim_max = 64;', 'setrlimit(RLIMIT_FSIZE, &rl);',
         "sandbox.c — these limits bound what the child may consume, and say "
         "nothing whatsoever about what it may reach"),
        "q_t2_11.png",
        "Q11 evidence: every resource control functioned exactly as designed, and "
        "the sample still read the system password file.")

print("qa module loaded")
