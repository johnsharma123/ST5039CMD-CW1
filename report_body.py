# report_body.py - Sections 1 to 3 of the CW1 report. Executed by build_report.py.

# ---------------------------------------------------------------- helper ------

def code_excerpt(path, start_marker, end_marker, caption, fontsize=Pt(8.6),
                 context=None):
    """Quote a short, contiguous region of a real source file, from the first line
    containing start_marker to the first line at or after it containing
    end_marker, inclusive. Nothing is removed from between the two, so the snippet
    is genuine unedited code. Complete files are in the GitHub repository; only
    the lines that carry the argument are reproduced here."""
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        src = f.read().replace('\t', '    ').split('\n')
    try:
        i = next(k for k, l in enumerate(src) if start_marker in l)
    except StopIteration:
        print("  SNIPPET START NOT FOUND:", start_marker, "in", path)
        return
    try:
        j = next(k for k in range(i, len(src)) if end_marker in src[k])
    except StopIteration:
        print("  SNIPPET END NOT FOUND:", end_marker, "in", path)
        return

    lines = src[i:j + 1]
    if context:
        # Enclosing signature, given as pipe-separated lines, so the reader can
        # see which function the region belongs to.
        lines = context.split('|') + ["    ..."] + lines

    cap = doc.add_paragraph(style='Caption')
    cap.alignment = WD_ALIGN_PARAGRAPH.LEFT
    cap.paragraph_format.space_before = Pt(8)
    cap.paragraph_format.space_after = Pt(3)
    set_run(cap.add_run("Listing "), size=Pt(10), bold=True)
    field(cap, r' SEQ Listing \* ARABIC ')
    set_run(cap.add_run(": " + caption), size=Pt(10))

    t = doc.add_table(rows=1, cols=1)
    t.style = 'Table Grid'
    cell = t.rows[0].cells[0]
    shade(cell, 'F7F8FA')
    cell.text = ""
    for n, ln in enumerate(lines):
        par = cell.paragraphs[0] if n == 0 else cell.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_after = Pt(0)
        par.paragraph_format.space_before = Pt(0)
        par.paragraph_format.line_spacing = 1.0
        set_run(par.add_run(ln if ln else " "), size=fontsize, font=CODEFONT)
    doc.add_paragraph().paragraph_format.space_after = Pt(6)


# ================================================== 1. Introduction ==========
h("1. Introduction", 1)

p("An operating system is the only component in a running system whose "
  "decisions a program cannot argue with. A process can lie about how "
  "much processor time it has used and can refuse a request to shut down, "
  "but it cannot grant itself a user identity the kernel has taken away, "
  "nor survive a signal the kernel delivers without asking. Both tasks "
  "rely on that asymmetry deliberately.")

p("Task 1 splits an authentication service, the classic example of a "
  "program that needs privilege briefly and keeps it far too long, into "
  "two executables so the half exposed to user input holds nothing worth "
  "stealing. Task 2 asks what can still be guaranteed about code that "
  "cannot be trusted at all. Both answers came from running the programs "
  "and observing the kernel, so every claim below is tied to a numbered "
  "figure of captured output. All work used Kali GNU/Linux under WSL2 "
  "with GCC 15.2.0.")

pagebreak()

# ============================== 2. Task 1 ====================================
h("2. Task 1: Privilege Separation in Password Validation", 1)

h("2.1 Design and Architecture", 2)

p("The insecurity of a single-process authenticator is structural. One "
  "address space holds both the parser that accepts hostile input and the "
  "credential data that input is trying to reach, so any memory-safety "
  "defect in the first exposes the second. This design separates the two "
  "concerns into different processes with different identities, following "
  "least privilege (Saltzer & Schroeder, 1975) as applied to this exact "
  "problem by Provos, Friedl and Honeyman (2003).")

p("Two executables were written. The frontend owns the terminal and every "
  "byte typed, finishing as the unprivileged account authclient. The "
  "backend owns the credential store, starts with an effective uid of "
  "zero purely to open it, then becomes authsvc permanently. Neither can "
  "read the other's memory, because they are separate processes and "
  "because execve(2) discards the child's inherited image. Figure 1 shows "
  "the arrangement, Figure 2 the ordering.")

figure(os.path.join(DIAGS, "diagram1_task1_architecture.png"),
       "Architecture of the privilege-separated authentication service. The "
       "plaintext credential is confined to a page-locked shared memory segment "
       "and never enters the socket.")

figure(os.path.join(DIAGS, "diagram2_task1_privilege_timeline.png"),
       "Privilege lifecycle of the validator. Authority is consumed by stages 2 "
       "and 3 and discarded at stage 4, before stage 6 parses any "
       "attacker-influenced input.")

p("One decision goes beyond the brief: the password is never transmitted "
  "over the socket. The frontend creates a POSIX shared memory segment "
  "readable only by the validator's account, locks it with mlock(2), "
  "writes the secret there, and sends only the segment name and length. "
  "The plaintext therefore exists in one nameable location both processes "
  "can erase, rather than in kernel socket buffers neither controls. "
  "Table 1 maps each requirement to its mechanism.")

table_caption("Task 1 requirements mapped to the operating system mechanism "
              "used and the evidence that demonstrates it")
make_table(
    ["Requirement", "Mechanism used", "Evidence"],
    [["Process isolation, two executables",
      "`fork(2)` then `execve(2)` on a separate binary",
      "Figure 5, Figure 8"],
     ["Secure IPC with credentials",
      "`AF_UNIX` stream socket, mode 0660, `SO_PEERCRED`",
      "Figure 6, Figures 12–14"],
     ["Privilege dropping",
      "`setgroups(2)`, `setresgid(2)`, `setresuid(2)`",
      "Figure 5, Figure 7"],
     ["Runtime verification",
      "`geteuid(2)` and `/proc/self/status`",
      "Figure 5, Figure 8"],
     ["Attack resistance",
      "Peer authorisation plus opcode and framing validation",
      "Figures 10–14"],
     ["Shared memory for the password buffer",
      "`shm_open(3)`, `mmap(2)`, `mlock(2)`, `explicit_bzero(3)`",
      "Figure 5, Figure 15"]],
    widths=[1.9, 2.5, 1.4])

h("2.2 Implementation", 2)

p("The backend's startup is the design compressed into one ordering: "
  "assert privilege, use it, discard it, prove it is gone, then accept "
  "input. In Listing 1 supplementary groups are cleared first because "
  "they survive a change of uid; the gid is changed before the uid, since "
  "reversing that order leaves no authority to change the gid at all; and "
  "PR_SET_NO_NEW_PRIVS blocks any later privilege gain through a "
  "set-user-ID binary.")

code_excerpt(os.path.join(T1, "backend.c"),
             "if (setgroups(0, NULL) != 0)",
             'die("setresuid(%d)", (int)pw->pw_uid);',
             "backend.c, drop_privileges_permanently() — the irreversible drop, "
             "in the order that makes it irreversible",
             context="static void drop_privileges_permanently(const char *svc_user)|{")

p("Verification is a separate step rather than an assumption, because a "
  "drop that silently fails is worse than none: the program continues "
  "believing it is safe. Listing 2 checks the effective uid, prints the "
  "kernel's view from /proc/self/status, then attempts to regain uid 0 "
  "and to reopen the credential file. Both must fail, and if either "
  "succeeds the process refuses to serve.")

code_excerpt(os.path.join(T1, "backend.c"),
             "/* Irreversibility test 1",
             "AUTH_DB_PATH, errno, strerror(errno));",
             "backend.c, verify_drop() — the two deliberate negative tests that "
             "prove the drop cannot be undone",
             context="static int verify_drop(uid_t expect_uid)|{")

p("Isolation is created by fork(2) followed immediately by execve(2) on a "
  "different binary (Listing 3). This is where a thread-based design "
  "fails: threads share one address space by definition, so no care "
  "inside them produces the boundary execve gives for free.")

code_excerpt(os.path.join(T1, "frontend.c"),
             "    if (pid == 0) {",
             "        _exit(127);",
             "frontend.c, spawn_backend() — fork(2) then execve(2) on a different "
             "executable, which is the isolation a thread cannot give",
             context="static pid_t spawn_backend(const char *backend_path, "
                     "const char *self_path)|{|    pid_t pid = fork();")

p("Requests are authorised before they are parsed. The kernel records the "
  "peer's pid, uid and gid at connect(2) time and exposes them through "
  "SO_PEERCRED, so those values cannot be forged in the message. Listing "
  "4 applies three tiers: sanctioned account, launching process, and "
  "expected executable image. The third is honest about its own failure, "
  "since reading another process's /proc/<pid>/exe needs "
  "PTRACE_MODE_READ, which this process lost by dropping privilege.")

code_excerpt(os.path.join(T1, "backend.c"),
             "    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED",
             '                       "%d", (int)cr.pid, (int)g_expect_pid);',
             "backend.c, authorise_peer() — tiers 1 and 2, decided from "
             "credentials the kernel supplies rather than from the message",
             context="static int authorise_peer(int fd, struct ucred *out)|{")

p("Credentials are never stored in plaintext. Each record holds a 16-byte "
  "salt from /dev/urandom and a SHA-256 digest iterated 150,000 times, "
  "following NIST SP 800-63B (Grassi et al., 2017) and OWASP (2021). "
  "Comparison is constant-time, so matching leading bytes cannot be "
  "recovered from timing.")

h("2.3 Testing and Results", 2)

p("The service builds with -Wall -Wextra -Wshadow -Wformat=2 and "
  "-D_FORTIFY_SOURCE=2 without a single warning (Figure 3). Provisioning "
  "creates the two service accounts and writes the credential file mode "
  "0600 owned by root, containing only salts and digests (Figure 4).")

figure(os.path.join(SHOTS, "shot01_t1_build.png"),
       "Task 1 building cleanly with all warnings enabled and no diagnostics "
       "emitted.")

figure(os.path.join(SHOTS, "shot02_t1_provision.png"),
       "Provisioning: the credential store is created mode 0600 owned by root, "
       "and the two unprivileged service accounts are established.")

p("Figure 5 captures the successful case: the frontend starts as uid 0, "
  "forks, the child execve()s the backend, and the frontend drops to uid "
  "997, proving it by attempting to return to root and receiving EPERM. "
  "The backend loads its credential records while euid is still 0, binds "
  "its socket, then drops to uid 999. Figure 6 shows all three peer tiers "
  "evaluated and a verdict served by uid 999.")

figure(os.path.join(SHOTS, "shot03_t1_drop.png"),
       "Successful authentication, first half: process creation, the shared "
       "segment being locked into RAM, and both processes dropping privilege.")

figure(os.path.join(SHOTS, "shot04_t1_verdict.png"),
       "Successful authentication, second half: /proc verification, the two "
       "negative tests, peer authorisation, and a GRANTED verdict served by "
       "uid 999.")

p("Because a program's own logging is not independent evidence, the same "
  "run was traced at the system call boundary. Figure 7 shows setgroups, "
  "setresgid and setresuid succeeding in both processes and every later "
  "setresuid(0,0,0) returning EPERM. Figure 8 reads the state directly "
  "from /proc, and Table 2 summarises the change.")

figure(os.path.join(SHOTS, "shot11_t1_strace.png"),
       "System call trace of both processes. Each attempt to regain uid 0 is "
       "refused by the kernel with EPERM.")

figure(os.path.join(SHOTS, "shot12_t1_proc.png"),
       "Independent verification from /proc: identical real, effective, saved "
       "and filesystem uids, no capabilities, NoNewPrivs set, and non-zero "
       "locked memory.")

table_caption("Observed privilege state of the validator before and after the "
              "drop, read from /proc and from syscall return values")
make_table(
    ["Indicator", "Before the drop", "After the drop"],
    [["`Uid:` in `/proc/<pid>/status`", "`0 0 0 0`", "`999 999 999 999`"],
     ["`Gid:` in `/proc/<pid>/status`", "`0 0 0 0`", "`987 987 987 987`"],
     ["Supplementary groups", "root's groups", "none"],
     ["`CapEff` / `CapPrm`", "full set", "`0000000000000000`"],
     ["`NoNewPrivs`", "`0`", "`1`"],
     ["`setresuid(0,0,0)`", "succeeds", "`EPERM`"],
     ["`open(\"/etc/authsvc/authdb\")`", "succeeds", "`EACCES`"],
     ["`VmLck`", "0 kB", "8 kB (credential table pinned)"]],
    widths=[2.0, 1.9, 2.0])

p("Five negative scenarios followed. An incorrect password is refused "
  "while still served by the unprivileged uid (Figure 9); an "
  "unimplemented opcode is refused (Figure 10); corrupted framing is "
  "refused before any field is trusted (Figure 11). The three peer tests "
  "are the most informative because each is stopped by a different "
  "mechanism: a root attacker on identity (Figure 12), a "
  "correctly-accounted attacker on process identity (Figure 13), and an "
  "ordinary user at connect(2) by socket permissions (Figure 14). Table 3 "
  "collects the results.")

figure(os.path.join(SHOTS, "shot05_t1_wrongpass.png"),
       "An incorrect credential is refused, and the reply confirms the decision "
       "was made by an unprivileged process.")

figure(os.path.join(SHOTS, "shot06_t1_opcode.png"),
       "A structurally valid request carrying an unimplemented opcode is "
       "refused.")

figure(os.path.join(SHOTS, "shot07_t1_magic.png"),
       "A request with corrupted framing is rejected before any field is "
       "interpreted.")

figure(os.path.join(SHOTS, "shot08_t1_atk_root.png"),
       "Attack 1: an unauthorised process running as root. The message is "
       "perfectly formed, so the refusal comes from SO_PEERCRED, not from "
       "content inspection.")

figure(os.path.join(SHOTS, "shot09_t1_atk_client.png"),
       "Attack 2: an attacker running as the sanctioned account. Tier 1 passes "
       "on uid and tier 2 refuses on process identity.")

figure(os.path.join(SHOTS, "shot10_t1_atk_user.png"),
       "Attack 3: an ordinary desktop user is stopped by discretionary access "
       "control at connect(2), before a single protocol byte is sent.")

table_caption("Task 1 test matrix. Each row was executed and captured; the "
              "figure column gives the evidence")
make_table(
    ["#", "Scenario", "Expected", "Observed", "Fig."],
    [["1", "Correct credential", "GRANTED", "GRANTED, served by uid 999", "5, 6"],
     ["2", "Incorrect credential", "DENIED", "DENIED, served by uid 999", "9"],
     ["3", "Opcode `OP_DUMPDB`", "Refused", "UNSUPPORTED_OPCODE", "10"],
     ["4", "Magic `0xdeadbeef`", "Refused", "MALFORMED_REQUEST", "11"],
     ["5", "Attacker as root", "Refused", "UNAUTHORISED_PEER (tier 1)", "12"],
     ["6", "Attacker as authclient", "Refused", "UNAUTHORISED_PEER (tier 2)", "13"],
     ["7", "Attacker as ordinary user", "Refused", "`EACCES` at `connect(2)`", "14"],
     ["8", "Regain root after drop", "Fail", "`EPERM`", "5, 7"],
     ["9", "Reopen credential store", "Fail", "`EACCES`", "6"]],
    widths=[0.35, 1.7, 0.95, 2.0, 0.6])

p("The final evidence concerns memory hygiene. Two functions differing "
  "only in their last statement were compiled at -O2 and disassembled. "
  "Figure 15 shows the one ending in memset containing calls to snprintf "
  "and the consumer only, the store having been identified as dead and "
  "removed, while the one ending in explicit_bzero retains all three "
  "calls. This is CWE-14 (MITRE, 2024a) observed in machine code rather "
  "than described.")

figure(os.path.join(SHOTS, "shot13_t1_disasm.png"),
       "Disassembly evidence. The memset in naive_wipe() has been eliminated "
       "entirely; explicit_bzero in the otherwise identical explicit_wipe() "
       "survives as a real call.")

h("2.4 Investigation Questions", 2)

task1_questions()

pagebreak()

# ============================== 3. Task 2 ====================================
h("3. Task 2: User-Space Malware Analysis Sandbox", 1)

h("3.1 Design and Architecture", 2)

p("The design rule is that the monitored program takes no part in its own "
  "monitoring. It is never asked how much processor time it used, never "
  "asked to stop, and given no handle on the machinery constraining it. "
  "Everything the supervisor knows it reads from the kernel through "
  "/proc, and everything it enforces it applies through signals and "
  "resource limits the child cannot revoke. This external stance matches "
  "the dynamic analysis architectures surveyed by Egele et al. (2012).")

p("The supervisor forks a child, applies resource limits, and replaces "
  "the child with the untrusted binary through execve(2). It then runs "
  "four worker threads: a sampler polling /proc, a watchdog escalating "
  "signals, a reaper blocked in waitpid(2), and a logger. Concurrency is "
  "not decorative: the reaper must block to obtain an accurate exit "
  "status, so if observation shared that thread it would stop exactly "
  "when most needed.")

figure(os.path.join(DIAGS, "diagram3_task2_architecture.png"),
       "Sandbox architecture. Four supervisor threads publish and consume shared "
       "state through C11 atomics while the untrusted child is observed entirely "
       "from outside.")

figure(os.path.join(DIAGS, "diagram4_task2_escalation.png"),
       "Termination policy as a state machine, annotated with the transitions "
       "actually observed for each test binary.")

p("Enforcement is layered so no single component is load-bearing. Kernel "
  "resource limits are applied after fork and before execve and cannot be "
  "raised afterwards without CAP_SYS_RESOURCE, so they hold even if every "
  "supervisor thread stalls. Above them sits the external watchdog, whose "
  "deadlines are measured by its own monotonic clock. Table 4 lists the "
  "controls.")

table_caption("Sandbox controls, the layer each belongs to, and how it is "
              "enforced")
make_table(
    ["Control", "Layer", "Enforcement"],
    [["Wall-clock deadline", "Supervisor", "`CLOCK_MONOTONIC`, then `SIGTERM`/`SIGKILL`"],
     ["CPU budget", "Supervisor", "`utime+stime` from `/proc/<pid>/stat`"],
     ["Resident memory ceiling", "Supervisor", "`rss` field of `/proc/<pid>/stat`"],
     ["Task count ceiling", "Supervisor", "`num_threads` from `/proc/<pid>/stat`"],
     ["Hard CPU limit", "Kernel", "`RLIMIT_CPU`, backstop above the policy"],
     ["Address space limit", "Kernel", "`RLIMIT_AS`, allocation fails at source"],
     ["Process count limit", "Kernel", "`RLIMIT_NPROC` set to 64"],
     ["File size limit", "Kernel", "`RLIMIT_FSIZE` 1 MiB, raises `SIGXFSZ`"],
     ["No core dumps", "Kernel", "`RLIMIT_CORE` set to 0"],
     ["No privilege gain", "Kernel", "`PR_SET_NO_NEW_PRIVS`"],
     ["Subtree termination", "Kernel", "`setpgid(2)` plus `kill(-pgid, ...)`"],
     ["Authority confinement", "Kernel", "optional `setresuid(2)` to `sandboxee`"]],
    widths=[1.7, 1.0, 3.1])

h("3.2 Implementation", 2)

p("Observation reads /proc directly. Listing 5 scans backwards from the "
  "last closing parenthesis rather than using a naive format string, "
  "because the second field of /proc/<pid>/stat is the executable name "
  "and an untrusted binary may deliberately contain spaces or parentheses "
  "in its own name. A sloppy parser here is an input-validation flaw "
  "driven by attacker-controlled data.")

code_excerpt(os.path.join(T2, "sandbox.c"),
             "    p = strrchr(buf, ')');",
             "    *threads   = num_threads;",
             "sandbox.c, sample_proc() — external observation, parsed backwards "
             "because the process name is attacker-controlled",
             context="static int sample_proc(pid_t pid, long *cpu_ticks, "
                     "long *rss_kb, long *threads)|{")

p("Enforcement escalates. Listing 6 sends SIGTERM to the negated process "
  "group so anything the child forked dies with it, waits out a grace "
  "period, then sends SIGKILL if the child survives. A single escalating "
  "thread is elected with atomic_compare_exchange_strong, so simultaneous "
  "breaches produce one escalation and a coherent verdict.")

code_excerpt(os.path.join(T2, "sandbox.c"),
             "    if (!atomic_compare_exchange_strong(&g_sh.term_sent",
             "        kill(-g_child, SIGKILL);",
             "sandbox.c, escalate() — atomic election of one escalating thread, "
             "then SIGTERM and SIGKILL to the whole process group",
             context="static void escalate(const char *reason)|{|"
                     "    int expected = 0;")

p("Listing 7 shows the child-side setup applied between fork and execve. "
  "The final block is the most important addition beyond the brief, for "
  "the reason given in Section 3.3: resource limits bound what a process "
  "consumes, but only a change of identity bounds what it can reach.")

code_excerpt(os.path.join(T2, "sandbox.c"),
             "    if (g_pol.drop_user && geteuid() == 0) {",
             "            _exit(126);",
             "sandbox.c, apply_child_limits() — the confinement of authority that "
             "resource limits alone do not provide, applied before execve",
             context="static void apply_child_limits(void)|{|"
                     "    struct rlimit rl;")

p("Six test binaries were written so each control could be exercised "
  "independently (Table 5). The most useful is sig_ignorer, which handles "
  "every signal a process may catch and then sleeps, so it consumes "
  "almost no processor time and cannot be caught by a CPU budget.")

table_caption("Test binaries and the specific control each is designed to "
              "exercise")
make_table(
    ["Binary", "Behaviour", "Control exercised"],
    [["`benign`", "prints, sleeps, exits 0", "control case: no intervention"],
     ["`cpu_hog`", "unbounded compute loop", "external CPU budget"],
     ["`sig_ignorer`", "catches and ignores SIGTERM", "escalation to `SIGKILL`"],
     ["`mem_hog`", "allocates and touches pages", "resident memory ceiling"],
     ["`fork_bomber`", "spawns 12 descendants", "process group termination"],
     ["`exfil_attempt`", "probes secrets, writes 8 MiB", "`RLIMIT_FSIZE`, authority"]],
    widths=[1.2, 2.1, 2.5])

h("3.3 Testing and Results", 2)

p("The supervisor compiles without warnings (Figure 18). The control case "
  "runs to completion untouched, exiting with status 0 after about one "
  "second with no signal issued (Figure 19), establishing that the "
  "sandbox does not distort ordinary execution.")

figure(os.path.join(SHOTS, "shot14_t2_build.png"),
       "The sandbox and all six test binaries building cleanly with warnings "
       "enabled.")

figure(os.path.join(SHOTS, "shot15_t2_benign.png"),
       "Control case: a well-behaved binary completes on its own and no signal "
       "is issued.")

p("The CPU budget was enforced at 1.05 seconds of observed processor time "
  "against a 1.00 second policy, an overshoot consistent with the "
  "sampling period (Figure 20). Figure 21 is the decisive result: the "
  "target caught SIGTERM, printed that it was ignoring it, and continued, "
  "so after the grace period the watchdog escalated and the reaper "
  "recorded termination by signal 9. Its CPU column reads 0.000 seconds, "
  "so a CPU budget alone would never have stopped it.")

figure(os.path.join(SHOTS, "shot16_t2_cpuhog.png"),
       "CPU budget enforced from outside. The 50 ms overshoot corresponds to the "
       "sampling period.")

figure(os.path.join(SHOTS, "shot17_t2_sigignorer.png"),
       "The decisive test: the target catches and ignores SIGTERM, so the "
       "watchdog escalates to SIGKILL. Observed CPU time is zero throughout.")

p("The memory ceiling triggered at 38,528 kB against a 32,768 kB policy "
  "(Figure 22). Because the child sits in its own process group and "
  "signals go to the negated pgid, terminating the fork bomber removed "
  "all twelve descendants and a subsequent count returned zero (Figure "
  "23). Figure 24 confirms five supervisor threads during monitoring.")

figure(os.path.join(SHOTS, "shot18_t2_memhog.png"),
       "Resident memory ceiling enforced using the rss field of "
       "/proc/<pid>/stat.")

figure(os.path.join(SHOTS, "shot19_t2_forkbomber.png"),
       "Process group termination. Signalling the negated pgid removes the "
       "entire subtree, leaving no descendants.")

figure(os.path.join(SHOTS, "shot23_t2_threads.png"),
       "Thread inventory of the supervisor during monitoring: five threads, so "
       "observation continues while the reaper blocks in waitpid(2).")

p("The concurrency claim was measured, not asserted. Four threads each "
  "incremented two counters 200,000 times, one volatile and one _Atomic. "
  "The atomic counter reached the expected 800,000; the volatile counter "
  "reached 355,753, losing 444,247 updates (Figure 25, Table 6). Losing "
  "55 per cent of updates on a counter guarding a termination decision "
  "means a sandbox that sometimes fails to terminate.")

figure(os.path.join(SHOTS, "shot22_t2_race.png"),
       "Measured cost of using volatile instead of an atomic type for a shared "
       "counter under genuine concurrency.")

table_caption("Measured outcome of 4 threads x 200,000 increments on a shared "
              "counter")
make_table(
    ["Counter declaration", "Expected", "Observed", "Updates lost"],
    [["`volatile long`", "800,000", "355,753", "444,247 (55.5%)"],
     ["`_Atomic long`", "800,000", "800,000", "0 (0.0%)"]],
    widths=[1.9, 1.1, 1.1, 1.7])

p("The most valuable result was unplanned. Run under a supervisor started "
  "as root, the probe opened /etc/shadow, the Task 1 credential store and "
  "/proc/1/environ, and only the file size limit stopped its 8 MiB write "
  "(Figure 26). Every timing and resource control worked correctly, yet "
  "the binary reached everything of value on the host. Repeating it with "
  "a privilege drop reversed the outcome entirely (Figure 27, Table 7).")

figure(os.path.join(SHOTS, "shot20_t2_exfil_root.png"),
       "Probe run WITHOUT privilege separation. Resource limits are enforced, "
       "yet the untrusted binary reads /etc/shadow and the Task 1 credential "
       "store.")

figure(os.path.join(SHOTS, "shot21_t2_exfil_drop.png"),
       "The identical probe WITH privilege separation. Every access is refused, "
       "showing that resource control and authority control are different "
       "guarantees.")

table_caption("The same probe binary under identical resource policy, with and "
              "without confinement of the child's authority")
make_table(
    ["Probe attempt", "Supervisor as root", "Child dropped to `sandboxee`"],
    [["`open(\"/etc/shadow\")`", "succeeded", "`EACCES`"],
     ["`open(\"/etc/authsvc/authdb\")`", "succeeded", "`EACCES`"],
     ["`open(\"/proc/1/environ\")`", "succeeded", "`EACCES`"],
     ["8 MiB write to `/tmp`", "`SIGXFSZ` at 1 MiB", "`EACCES` at `open`"],
     ["Effective uid of target", "`0`", "`995`"]],
    widths=[2.1, 1.6, 2.1])

table_caption("Task 2 results. Every row was executed and captured")
make_table(
    ["#", "Target", "Policy", "Outcome", "Fig."],
    [["1", "`benign`", "wall 5 s, cpu 2 s", "exited 0, no signal", "19"],
     ["2", "`cpu_hog`", "cpu 1 s", "`SIGTERM` at 1.05 s cpu", "20"],
     ["3", "`sig_ignorer`", "wall 2 s, grace 600 ms", "`SIGKILL` after refusing `SIGTERM`", "21"],
     ["4", "`mem_hog`", "rss 32,768 kB", "`SIGTERM` at 38,528 kB", "22"],
     ["5", "`fork_bomber`", "wall 3 s", "subtree removed, 0 survivors", "23"],
     ["6", "`exfil_attempt`", "as root", "secrets reachable", "26"],
     ["7", "`exfil_attempt`", "dropped to `sandboxee`", "all access refused", "27"]],
    widths=[0.35, 1.35, 1.5, 2.1, 0.5])

h("3.4 Investigation Questions", 2)

task2_questions()

pagebreak()
print("body done")
