# report_qa.py - the investigation questions, each answered with the process that
# was run and the output it produced. Loaded by build_report.py before the body.
#
# Every quoted line is pulled at build time straight out of evidence/*.txt, the
# transcripts written by capture_evidence.sh on the Kali host, so an answer cannot
# drift away from the evidence that supports it. Timestamps are stripped for width
# only; nothing else is altered.
import re as _re

EV = os.path.join(BASE, "evidence")
_TS = _re.compile(r'^\[\d\d:\d\d:\d\d\.\d+\]\s*')


def ev_lines(blocks):
    """blocks = [(evidence_filename, [substring, ...]), ...]
    Returns the first line matching each substring, verbatim apart from the
    leading timestamp, in the order the substrings are given."""
    out = []
    for fname, pats in blocks:
        path = os.path.join(EV, fname)
        if not os.path.exists(path):
            print("  EVIDENCE FILE MISSING:", fname)
            continue
        with open(path, encoding='utf-8', errors='replace') as f:
            src = [l.rstrip() for l in f.read().replace('\t', '    ').split('\n')]
        if out:
            out.append("")
        for pat in pats:
            hit = next((l for l in src if pat in l), None)
            if hit is None:
                print("  EVIDENCE PATTERN MISS: %-22s %s" % (fname, pat))
                continue
            out.append(_TS.sub('', hit))
    return out


def qa_ev(n, question, answer, command, blocks, figref, fontsize=Pt(7.9)):
    """Question, a short answer, then the command and the output that proves it."""
    rich([("Q%d. " % n, dict(bold=True)), (question, dict(bold=True))],
         align='justify', space_after=2)
    p(answer, space_after=4)

    lines = ev_lines(blocks)

    t = doc.add_table(rows=1, cols=1)
    t.style = 'Table Grid'
    cell = t.rows[0].cells[0]
    shade(cell, 'F4F6F9')
    cell.text = ""

    par = cell.paragraphs[0]
    par.alignment = WD_ALIGN_PARAGRAPH.LEFT
    par.paragraph_format.space_after = Pt(1)
    par.paragraph_format.space_before = Pt(0)
    par.paragraph_format.line_spacing = 1.0
    set_run(par.add_run("Process:  "), size=Pt(8.2), bold=True, font=SERIF)
    set_run(par.add_run(command), size=fontsize, font=CODEFONT)

    par = cell.add_paragraph()
    par.paragraph_format.space_after = Pt(1)
    par.paragraph_format.space_before = Pt(3)
    par.paragraph_format.line_spacing = 1.0
    set_run(par.add_run("Observed output:"), size=Pt(8.2), bold=True, font=SERIF)

    for ln in lines:
        par = cell.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_after = Pt(0)
        par.paragraph_format.space_before = Pt(0)
        par.paragraph_format.line_spacing = 1.0
        par.paragraph_format.left_indent = Inches(0.08)
        set_run(par.add_run(ln if ln else " "), size=fontsize, font=CODEFONT)

    par = cell.add_paragraph()
    par.paragraph_format.space_before = Pt(3)
    par.paragraph_format.space_after = Pt(1)
    par.paragraph_format.line_spacing = 1.0
    set_run(par.add_run("Full capture: " + figref), size=Pt(8.2), italic=True,
            font=SERIF)

    doc.add_paragraph().paragraph_format.space_after = Pt(7)


# ============================================================ Task 1 ==========

def task1_questions():
    p("Each question is answered directly, then demonstrated: the process "
      "that was executed is given, followed by the output it produced, quoted "
      "verbatim from the transcripts in Appendix B with only timestamps "
      "removed for width.", space_after=10, italic=True)

    qa_ev(1,
        "Why is it insecure for a single process to receive user input and access "
        "sensitive authentication data on a Linux system?",
                "The kernel's protection boundary is the process, not the function. One "
        "address space holds the parser and the credentials together, so any "
        "overflow there reads them. Split, the input-facing half ends as uid "
        "997 and owns nothing.",
        "sudo ./frontend --user alice --pass 'Str0ng!Passw0rd'",
        [("03_t1_success.txt", [
            "PROOF frontend dropped to uid=997",
            "PROOF getuid()=geteuid()=999",
            "Served by uid"])],
        "Figures 5 and 6")

    qa_ev(2,
        "How can the principle of least privilege be enforced at the operating "
        "system level using multiple processes rather than threads?",
                "Uid, gid and capabilities are process attributes that threads share, "
        "so a thread cannot hold less privilege than its siblings. Separate "
        "processes each take their own identity, and the unprivileged half "
        "cannot even signal the other.",
        "ls -l /proc/<backend>/exe ; grep -E 'Uid|Gid' /proc/<backend>/status",
        [("09_t1_proc_evidence.txt", ["exe ->", "Uid:", "Gid:"]),
         ("03_t1_success.txt", ["kill("])],
        "Figure 8")

    qa_ev(3,
        "What risks remain if privilege dropping is incorrectly implemented?",
                "The failures are silent: seteuid(2) leaves 0 in the saved set, "
        "omitting setgroups(2) retains root's groups, and reversing gid and uid "
        "keeps gid 0. Verification is therefore mandatory before the service "
        "accepts anything.",
        "sudo ./frontend --user alice --pass 'Str0ng!Passw0rd'   # verify_drop()",
        [("03_t1_success.txt", [
            "PROOF setresuid(0,0,0) refused",
            "PROOF open(/etc/authsvc/authdb) refused",
            "privilege drop verified"])],
        "Figure 6")

    qa_ev(4,
        "How can two independent processes securely exchange authentication "
        "requests and results without exposing sensitive data to unauthorised "
        "processes?",
                "By pairing a channel the kernel protects with authorisation from "
        "kernel-supplied identity. The socket is mode 0660 and authorised by "
        "SO_PEERCRED, while the secret travels through a locked segment "
        "reachable by exactly two accounts.",
        "sudo ./frontend --user alice --pass 'Str0ng!Passw0rd'",
        [("03_t1_success.txt", [
            "PROOF segment /dev/shm",
            "never written to the socket",
            "listening on /run/authsvc/auth.sock"])],
        "Figure 5")

    qa_ev(5,
        "Why are UNIX domain sockets preferable to network sockets for local "
        "privileged communication?",
                "A UNIX socket never leaves the kernel, is an inode so file permissions "
        "gate it, and lets the kernel report the peer's real pid and uid. A TCP "
        "socket carries only a spoofable address.",
        "runuser -u johnthedon -- ./attacker      # an ordinary local account",
        [("07_t1_attackers.txt", [
            "blocked at connect(2)",
            "peer credentials from kernel",
            "tier 1 failed"])],
        "Figures 12 and 14")

    qa_ev(6,
        "What operating system mechanisms allow controlled sharing of data between "
        "processes without violating isolation?",
                "Shared memory, pipes, sockets and descriptor passing over SCM_RIGHTS. "
        "Sharing stays controlled because it is explicit and narrow: a named "
        "segment carries owner, group and mode, so the reachable set is "
        "enumerable.",
        "sudo ./frontend --user alice --pass '...' ; ls -l /dev/shm/",
        [("03_t1_success.txt", [
            "PROOF segment /dev/shm",
            "locked into RAM",
            "credential table locked into RAM"])],
        "Figure 5")

    qa_ev(7,
        "How can a process permanently relinquish root privileges after startup, "
        "and why must this be irreversible?",
                "By calling setgroups(2), setresgid(2) and setresuid(2) with identical "
        "real, effective and saved identifiers. If 0 remains in the saved set "
        "an attacker simply calls seteuid(0) and the separation is decoration.",
        "strace -f -e trace=setgroups,setresgid,setresuid,prctl ./frontend ...",
        [("08_t1_strace.txt", [
            "setgroups(0, NULL)",
            "setresgid(987, 987, 987)",
            "setresuid(999, 999, 999)",
            "setresuid(0, 0, 0)"])],
        "Figure 7")

    qa_ev(8,
        "What observable system indicators can be used to verify that privilege "
        "dropping has succeeded?",
                "Four independent ones: all four fields of the Uid and Gid lines, empty "
        "capability sets, an empty group list, and the two negative tests "
        "failing. VmLck separately confirms the credentials are pinned out of "
        "swap.",
        "grep -E 'Uid|Gid|Groups|Cap|NoNewPrivs|VmLck' /proc/<backend>/status",
        [("09_t1_proc_evidence.txt", [
            "Uid:", "Gid:", "Groups:", "CapEff:", "NoNewPrivs:", "VmLck:"])],
        "Figure 8")

    qa_ev(9,
        "How would an attacker benefit if a process unintentionally retained "
        "elevated privileges?",
                "Every later defect inherits that privilege. Task 2 measured this "
        "directly: under an identical resource policy the same probe read the "
        "password database as root, and was refused everywhere once confined "
        "(CWE-250).",
        "./sandbox -- ./test_binaries/exfil_attempt      # then with --drop-user",
        [("17_t2_exfil_root.txt", ["READABLE  /etc/shadow",
                                   "READABLE  /etc/authsvc/authdb"]),
         ("18_t2_exfil_dropped.txt", ["blocked   /etc/shadow",
                                      "blocked   /etc/authsvc/authdb"])],
        "Figures 26 and 27")

    qa_ev(10,
        "Why is clearing sensitive data from memory a security requirement even "
        "after authentication is complete?",
                "Freeing memory does not erase it. A password in a freed buffer can "
        "reach a core dump, a swap file or /proc/<pid>/mem, so both processes "
        "wipe the page and mlock(2) keeps it unswappable.",
        "sudo ./frontend --user alice --pass 'Str0ng!Passw0rd'",
        [("03_t1_success.txt", [
            "shared segment wiped with explicit_bzero",
            "secret segment wiped with explicit_bzero"]),
         ("09_t1_proc_evidence.txt", ["VmLck:"])],
        "Figure 6")

    qa_ev(11,
        "Why can standard memory clearing functions be unreliable according to the "
        "C language memory model?",
                "The standard permits any transformation preserving observable "
        "behaviour, and zeroing an object whose lifetime is ending is not "
        "observable, so the store is removable. At -O2 the memset call is "
        "simply absent (CWE-14).",
        "gcc -O2 -c wipe_demo.c && objdump -dr wipe_demo.o   # naive_wipe()",
        [("10_t1_disasm.txt", [
            "naive_wipe(): the memset has been DELETED",
            "snprintf", "consume",
            "no call to memset exists"])],
        "Figure 15")

    qa_ev(12,
        "How does the use of explicit memory primitives mitigate this risk?",
                "explicit_bzero(3) guarantees the write happens and survives dead-store "
        "elimination. Compiled at the same level from an otherwise identical "
        "function, the wipe is emitted as a real call; a volatile pointer is "
        "the portable fallback.",
        "gcc -O2 -c wipe_demo.c && objdump -dr wipe_demo.o   # explicit_wipe()",
        [("10_t1_disasm.txt", [
            "explicit_wipe(): the wipe is RETAINED",
            "explicit_bzero",
            "emitted as a real call"])],
        "Figure 15")


# ============================================================ Task 2 ==========

def task2_questions():
    p("As in Section 2.4, each answer is followed by the process that was executed "
      "and the output it produced, quoted from the transcripts in Appendix B.",
      space_after=10, italic=True)

    qa_ev(1,
        "Why is process-level isolation preferred over in-process containment for "
        "executing untrusted binaries?",
                "In-process containment asks untrusted code to respect a boundary it "
        "can corrupt. Process isolation moves that boundary into the kernel: "
        "the child runs in its own process group and holds none of the "
        "supervisor's machinery.",
        "./sandbox --wall 5 --cpu 2 -- ./test_binaries/benign",
        [("12_t2_benign.txt", [
            "in its own process group",
            "polling /proc",
            "disposition"])],
        "Figure 19")

    qa_ev(2,
        "How does the parent-child process model support monitoring and enforcement "
        "of execution policies?",
                "The parent sets limits and identity before execve, can signal the "
        "whole process group, and gets the authoritative disposition from "
        "waitpid(2), which is what distinguishes a voluntary exit from a "
        "killing.",
        "./sandbox --wall 2 --cpu 5 --grace 600 -- ./test_binaries/sig_ignorer",
        [("14_t2_sig_ignorer.txt", [
            "blocking in waitpid",
            "child was terminated by signal 9",
            "disposition"])],
        "Figure 21")

    qa_ev(3,
        "What security assumptions change when untrusted code is executed via "
        "execve()?",
                "Assumptions resting on known code become void, since the image is "
        "replaced uninspected. Only pid, process group, resource limits, "
        "descriptors and credentials cross execve, so every guarantee must be "
        "established beforehand.",
        "./sandbox --drop-user sandboxee -- ./test_binaries/exfil_attempt",
        [("18_t2_exfil_dropped.txt", [
            "SANDBOXED env var",
            "probing for reachable secrets",
            "blocked   /etc/shadow",
            "blocked at open"])],
        "Figure 27")

    qa_ev(4,
        "How can CPU usage and execution time be measured externally by a "
        "supervising process?",
                "By summing the utime and stime fields of /proc/<pid>/stat and dividing "
        "by the clock tick. The scheduler maintains those counters, so the "
        "figure is the kernel's accounting rather than a self-report.",
        "./sandbox --wall 10 --cpu 1 -- ./test_binaries/cpu_hog",
        [("13_t2_cpu_hog.txt", [
            "CPU budget exhausted",
            "CPU time observed",
            "wall-clock elapsed"])],
        "Figure 20")

    qa_ev(5,
        "Why must time-based enforcement be independent of the monitored process's "
        "cooperation?",
                "Because a target that must consent can withhold it. The deadline below "
        "was enforced while the child sat in pause(2) having used no processor "
        "time, so nothing about it depended on the child's cooperation.",
        "./sandbox --wall 2 --cpu 5 --grace 600 -- ./test_binaries/sig_ignorer",
        [("14_t2_sig_ignorer.txt", [
            "wall-clock limit exceeded",
            "CPU time observed",
            "verdict"])],
        "Figure 21")

    qa_ev(6,
        "What role do signals play in enforcing termination policies?",
                "They give graduated compulsion. SIGTERM is a request a well-behaved "
        "program may honour by exiting cleanly; SIGKILL cannot be caught, "
        "blocked or ignored, so it is the guarantee that backs the request.",
        "./sandbox --wall 2 --cpu 5 --grace 600 -- ./test_binaries/sig_ignorer",
        [("14_t2_sig_ignorer.txt", [
            "sending SIGTERM to process group",
            "caught a termination signal and IGNORED it",
            "escalating to SIGKILL",
            "terminated by signal 9"])],
        "Figure 21")

    qa_ev(7,
        "Why is concurrency required in a sandbox monitoring system?",
                "Because the operations block at different times and must not block "
        "each other: waitpid(2) has to block for an accurate status while "
        "sampling continues and the deadline stays enforceable.",
        "ps -L -p <sandbox> -o pid,tid,comm,stat ; grep Threads /proc/<pid>/status",
        [("20_t2_threads.txt", ["PID", "Threads:"])],
        "Figure 24")

    qa_ev(8,
        "How can shared state between monitoring threads introduce subtle race "
        "conditions?",
                "The dangerous cases are not obviously concurrent. A counter "
        "incremented from two threads loses updates, and a watchdog preempted "
        "between testing a flag and acting on it escalates twice.",
        "./sandbox --race-demo        # 4 threads x 200,000 increments",
        [("19_t2_race.txt", [
            "expected total",
            "volatile long counter",
            "_Atomic long counter"])],
        "Figure 25")

    qa_ev(9,
        "Why does the C language memory model require atomic operations rather than "
        "volatile variables for synchronisation?",
                "volatile forces a re-read, but an increment is still load, add, store, "
        "so threads interleave. It gives neither atomicity nor ordering, "
        "whereas C11 atomics give both (Boehm & Adve, 2008).",
        "./sandbox --race-demo",
        [("19_t2_race.txt", [
            "volatile long counter",
            "_Atomic long counter",
            "increment remains load-add-store"])],
        "Figure 25")

    qa_ev(10,
        "How could timing channels or side effects be used to bypass sandbox "
        "restrictions?",
                "A sample can detect observation, and fixed-period sampling leaves "
        "blind gaps. The overshoot below is that gap made visible; a target "
        "engineered to exploit it would stay under the ceiling entirely.",
        "./sandbox --wall 10 --cpu 1 --sample 50 -- ./test_binaries/cpu_hog",
        [("13_t2_cpu_hog.txt", [
            "CPU budget exhausted",
            "samples taken",
            "CPU time observed"])],
        "Figure 20")

    qa_ev(11,
        "Why is understanding these limitations critical in real-world malware "
        "analysis?",
                "Because a sandbox shows what a sample did once, not what it can do. "
        "Below, every control functioned exactly as designed and the sample "
        "still read the system password file: a threat-model gap, not a bug.",
        "./sandbox --wall 3 --cpu 5 -- ./test_binaries/exfil_attempt",
        [("17_t2_exfil_root.txt", [
            "READABLE  /etc/shadow",
            "READABLE  /proc/1/environ",
            "attempting a large write",
            "signal 25 (File size limit exceeded)"])],
        "Figure 26")

print("qa module loaded")
