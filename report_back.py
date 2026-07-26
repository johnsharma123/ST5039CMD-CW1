# report_back.py - Sections 4 and 5, references and appendices.

# ==================================== 4. Critical Discussion =================
h("4. Critical Discussion and Limitations", 1)

p("Testing exposed three limitations worth stating plainly. The first is "
  "the boundary between resource control and authority, quantified in "
  "Table 7. Every mechanism the brief asks for in Task 2 was working "
  "correctly when the probe read /etc/shadow, because none of them was "
  "ever about authority. Resource limits answer how much a process may "
  "consume, not what it may reach. Only the change of identity closed "
  "that gap; production would add namespaces and seccomp filtering.")

p("The second is a genuine tension inside Task 1. The validator would "
  "like to confirm its peer's executable image, but reading another "
  "process's /proc/<pid>/exe needs PTRACE_MODE_READ, which it lost "
  "precisely by dropping privilege; the drop cost the service a security "
  "check. My implementation reports that tier unavailable rather than "
  "silently passing it. The correct answer is a socketpair established "
  "before the drop, proving identity by construction.")

p("The third is measurement granularity. Sampling every 50 milliseconds "
  "leaves short bursts invisible, seen as the CPU overshoot against Q10 in Section 3.5, and "
  "a shorter interval raises overhead without removing the gap; the "
  "structural fix is cgroup accounting. Testing also ran under WSL2, "
  "whose kernel differs from a bare-metal one, and the store uses "
  "iterated SHA-256 rather than Argon2.")

# ==================================== 5. Conclusion ==========================
h("5. Conclusion", 1)

p("Both tasks support the same conclusion from different directions: "
  "security properties that depend on a program's cooperation are not "
  "properties at all. In Task 1 the service was split into two "
  "executables with distinct identities, and syscall tracing, /proc "
  "inspection and two deliberate negative tests all showed the validator "
  "surrendering root irreversibly before parsing any user input. Three "
  "unauthorised peers were each refused by a different mechanism, and "
  "disassembly showed memset deleted by the optimiser while "
  "explicit_bzero survived.")

p("In Task 2 a four-thread supervisor enforced wall-clock, processor, "
  "memory and process-count policy on six untrusted binaries entirely "
  "from outside. A binary that caught and ignored SIGTERM was removed "
  "only by SIGKILL while consuming no measurable processor time, and a "
  "shared counter lost 444,247 of 800,000 updates when volatile replaced "
  "an atomic type. The most instructive result was unplanned: with every "
  "resource control functioning, an untrusted binary still read "
  "/etc/shadow, and only confining its identity stopped it.")

pagebreak()

# ==================================== References =============================
h("References", 1)

REFS = [
    ("Boehm, H.-J., & Adve, S. V. (2008). Foundations of the C++ concurrency "
     "memory model. ", "Proceedings of the 29th ACM SIGPLAN Conference on "
     "Programming Language Design and Implementation (PLDI '08)", ", 68–78. ",
     "https://doi.org/10.1145/1375581.1375591"),
    ("Chen, H., Wagner, D., & Dean, D. (2002). Setuid demystified. ",
     "Proceedings of the 11th USENIX Security Symposium", ", 171–190. ",
     "https://www.usenix.org/legacy/events/sec02/full_papers/chen/chen.pdf"),
    ("Egele, M., Scholte, T., Kirda, E., & Kruegel, C. (2012). A survey on "
     "automated dynamic malware-analysis techniques and tools. ",
     "ACM Computing Surveys, 44", "(2), 1–42. ",
     "https://doi.org/10.1145/2089125.2089126"),
    ("Grassi, P. A., Fenton, J. L., Newton, E. M., Perlner, R. A., Regenscheid, "
     "A. R., Burr, W. E., & Richer, J. P. (2017). ",
     "Digital identity guidelines: Authentication and lifecycle management "
     "(NIST SP 800-63B)", ". National Institute of Standards and Technology. ",
     "https://doi.org/10.6028/NIST.SP.800-63b"),
    ("Kerrisk, M. (2010). ", "The Linux programming interface: A Linux and UNIX "
     "system programming handbook", ". No Starch Press. ",
     "https://man7.org/tlpi/"),
    ("Kirat, D., Vigna, G., & Kruegel, C. (2014). BareCloud: Bare-metal "
     "analysis-based evasive malware detection. ",
     "Proceedings of the 23rd USENIX Security Symposium", ", 287–301. ",
     "https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/kirat"),
    ("Linux man-pages project. (2024a). ", "explicit_bzero(3) — Linux manual "
     "page", ". ", "https://man7.org/linux/man-pages/man3/explicit_bzero.3.html"),
    ("Linux man-pages project. (2024b). ", "prctl(2) — Linux manual page",
     ". ", "https://man7.org/linux/man-pages/man2/prctl.2.html"),
    ("Linux man-pages project. (2024c). ", "proc(5) — Linux manual page", ". ",
     "https://man7.org/linux/man-pages/man5/proc.5.html"),
    ("Linux man-pages project. (2024d). ", "setresuid(2) — Linux manual page",
     ". ", "https://man7.org/linux/man-pages/man2/setresuid.2.html"),
    ("Linux man-pages project. (2024e). ", "setrlimit(2) — Linux manual page",
     ". ", "https://man7.org/linux/man-pages/man2/setrlimit.2.html"),
    ("Linux man-pages project. (2024f). ", "signal(7) — Linux manual page",
     ". ", "https://man7.org/linux/man-pages/man7/signal.7.html"),
    ("Linux man-pages project. (2024g). ", "unix(7) — Linux manual page", ". ",
     "https://man7.org/linux/man-pages/man7/unix.7.html"),
    ("MITRE. (2024a). ", "CWE-14: Compiler removal of code to clear buffers",
     ". Common Weakness Enumeration. ",
     "https://cwe.mitre.org/data/definitions/14.html"),
    ("MITRE. (2024b). ", "CWE-250: Execution with unnecessary privileges",
     ". Common Weakness Enumeration. ",
     "https://cwe.mitre.org/data/definitions/250.html"),
    ("OWASP. (2021). ", "Password storage cheat sheet", ". Open Worldwide "
     "Application Security Project. ",
     "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"),
    ("Provos, N., Friedl, M., & Honeyman, P. (2003). Preventing privilege "
     "escalation. ", "Proceedings of the 12th USENIX Security Symposium",
     ", 231–242. ",
     "https://www.usenix.org/legacy/events/sec03/tech/provos_et_al.html"),
    ("Saltzer, J. H., & Schroeder, M. D. (1975). The protection of information "
     "in computer systems. ", "Proceedings of the IEEE, 63", "(9), 1278–1308. ",
     "https://doi.org/10.1109/PROC.1975.9939"),
    ("Silberschatz, A., Galvin, P. B., & Gagne, G. (2018). ",
     "Operating system concepts", " (10th ed.). Wiley.", None),
    ("Stevens, W. R., & Rago, S. A. (2013). ", "Advanced programming in the "
     "UNIX environment", " (3rd ed.). Addison-Wesley.", None),
    ("Wang, X., Chen, H., Cheung, A., Jia, Z., Zeldovich, N., & Kaashoek, M. F. "
     "(2012). Undefined behavior: What happened to my code? ",
     "Proceedings of the 3rd ACM SIGOPS Asia-Pacific Workshop on Systems "
     "(APSYS '12)", ", Article 9. ",
     "https://doi.org/10.1145/2349896.2349905"),
    ("Willems, C., Holz, T., & Freiling, F. (2007). Toward automated dynamic "
     "malware analysis using CWSandbox. ", "IEEE Security & Privacy, 5",
     "(2), 32–39. ", "https://doi.org/10.1109/MSP.2007.45"),
]

for pre, ital, post, url in REFS:
    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.LEFT
    par.paragraph_format.left_indent = Inches(0.5)
    par.paragraph_format.first_line_indent = Inches(-0.5)
    par.paragraph_format.space_after = Pt(10)
    par.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    set_run(par.add_run(pre))
    set_run(par.add_run(ital), italic=True)
    set_run(par.add_run(post))
    if url:
        hyperlink(par, url, url)

pagebreak()

# ==================================== Appendices =============================
h("Appendix A: Source Code Repository", 1)

p("The complete source for both tasks is published in the public GitHub "
  "repository accompanying this report rather than reproduced here, so that the "
  "report itself stays focused on the captured evidence. The short snippets "
  "quoted as Listings 1 to 7 in the main body are the lines that carry the "
  "argument; each is taken verbatim from the file named in its caption, and every "
  "file in the repository is byte-for-byte the code that produced the output in "
  "Figures 3 to 27.", space_after=10)

par = doc.add_paragraph()
par.alignment = WD_ALIGN_PARAGRAPH.LEFT
par.paragraph_format.space_after = Pt(12)
set_run(par.add_run("Repository: "), bold=True)
hyperlink(par, GITHUB, GITHUB)

p("The repository contains the following, with a README.md that explains how to "
  "interpret each task:", space_after=6)

table_caption("Source files in the repository, with the figure each contributes "
              "to")
make_table(
    ["Path", "Purpose", "Figures"],
    [["`Task1/protocol.h`", "Wire contract between the two processes", "5, 6"],
     ["`Task1/backend.c`", "Privileged validator; drops privilege permanently",
      "5, 6, 10–12"],
     ["`Task1/frontend.c`", "Unprivileged input handler; fork + execve", "5, 6"],
     ["`Task1/attacker.c`", "Unauthorised peer used in the refusal tests",
      "10, 11, 12"],
     ["`Task1/wipe_demo.c`", "memset vs explicit_bzero, for disassembly", "Q11, Q12"],
     ["`Task1/mkcred.c`", "Credential store provisioning tool", "4"],
     ["`Task1/sha256.c`, `sha256.h`",
      "SHA-256, key stretching, constant-time compare", "4"],
     ["`Task2/sandbox.c`", "Supervisor: fork/execve plus four threads", "27–29"],
     ["`Task2/test_binaries/` (6 files)",
      "benign, cpu_hog, sig_ignorer, mem_hog, fork_bomber, exfil_attempt",
      "28, 29"],
     ["`Task1/Makefile`, `Task2/Makefile`", "Build, setup and test targets",
      "3, 27"],
     ["`capture_evidence.sh`", "Reruns every scenario into `evidence/`", "all"],
     ["`README.md`", "How to interpret Task 1 and Task 2", "—"]],
    widths=[1.85, 2.75, 1.2])

pagebreak()
h("Appendix B: Full Captured Transcripts", 1)
p("The figures in the main body are photographs of a live terminal, each showing "
  "the command that was typed and the output beneath it. Where a run produced "
  "more output than fits in one terminal window, the complete transcript was also "
  "written to a text file. Those transcripts are in the evidence/ directory of the "
  "repository, one file per scenario, together with the sandbox termination logs "
  "in logs/. They are not reproduced here because every result they contain is "
  "already shown as a screenshot in Sections 2 and 3.", space_after=10)

table_caption("Captured transcripts in the repository, and where the "
              "corresponding screenshot appears in this report")
make_table(
    ["Transcript", "Scenario", "Shown as"],
    [["`evidence/01_task1_build.txt`", "Task 1 clean build", "Figure 3"],
     ["`evidence/02_task1_provision.txt`", "Credential store provisioning", "Figure 4"],
     ["`evidence/03_t1_success.txt`", "Successful authentication", "Figures 5, 6"],
     ["`evidence/04_t1_wrongpass.txt`", "Incorrect credential", "Figure 7"],
     ["`evidence/05_t1_bad_opcode.txt`", "Unimplemented opcode", "Figure 8"],
     ["`evidence/06_t1_bad_magic.txt`", "Corrupted framing", "Figure 9"],
     ["`evidence/07_t1_attackers.txt`", "Three unauthorised peers", "Figures 10\u201312"],
     ["`evidence/08_t1_strace.txt`", "Syscall trace of the drop", "Q7, Section 2.4"],
     ["`evidence/09_t1_proc_evidence.txt`", "/proc verification", "Q8, Section 2.4"],
     ["`evidence/10_t1_disasm.txt`", "memset versus explicit_bzero", "Q11, Q12"],
     ["`evidence/11_task2_build.txt`", "Task 2 clean build", "Figure 27"],
     ["`evidence/12_t2_benign.txt`", "Benign control case", "Q1, Section 3.5"],
     ["`evidence/13_t2_cpu_hog.txt`", "CPU budget enforced", "Q4, Section 3.5"],
     ["`evidence/14_t2_sig_ignorer.txt`", "SIGKILL escalation", "Q6, Section 3.5"],
     ["`evidence/15_t2_mem_hog.txt`", "Memory ceiling", "Figure 28"],
     ["`evidence/16_t2_fork_bomber.txt`", "Process group termination", "Figure 29"],
     ["`evidence/17_t2_exfil_root.txt`", "Probe without confinement", "Q9, Q11"],
     ["`evidence/18_t2_exfil_dropped.txt`", "Probe with confinement", "Q9, Q11"],
     ["`evidence/19_t2_race.txt`", "volatile versus atomic", "Q8, Q9"],
     ["`evidence/20_t2_threads.txt`", "Supervisor thread inventory", "Q7, Section 3.5"],
     ["`logs/t2_*.log`", "Termination logs, one per scenario", "Section 3.3"]],
    widths=[2.3, 2.4, 1.5])

pagebreak()
h("Appendix C: Reproducing These Results", 1)
p("All results were produced on Kali GNU/Linux running under WSL2 with GCC "
  "15.2.0 and GNU Binutils 2.46. The repository contains three scripts that "
  "regenerate everything in this report from source.", space_after=8)

numbered("Build and provision Task 1: cd Task1 && make all && sudo make setup. "
         "This creates the authsvc and authclient system accounts and writes "
         "/etc/authsvc/authdb with mode 0600.")
numbered("Build Task 2: cd Task2 && make all, which compiles the supervisor and "
         "all six test binaries.")
numbered("Regenerate every transcript: sudo ./capture_evidence.sh, which writes "
         "one text file per scenario into evidence/ and the sandbox logs into "
         "logs/.")
numbered("Regenerate the typeset figures and diagrams: python render_figures.py "
         "and python render_diagrams.py.")
numbered("Regenerate this document: python build_report.py. In Word, press "
         "Ctrl+A then F9 to populate the Table of Contents, the List of Figures, "
         "the List of Tables and all page numbers.")

p("A note on the figures in the main body: those were captured with "
  "capture_screenshots.ps1, which opens a real console window per scenario, "
  "runs the command, waits for a sentinel file confirming completion, and then "
  "photographs the window with PrintWindow. The prompt shown in each image comes "
  "from demo.sh, which prints the command immediately before executing it, so "
  "the command line visible in every figure is the command that produced the "
  "output beneath it.", space_before=8)

par = doc.add_paragraph()
par.alignment = WD_ALIGN_PARAGRAPH.LEFT
par.paragraph_format.space_before = Pt(10)
set_run(par.add_run("Repository: "), bold=True)
hyperlink(par, GITHUB, GITHUB)

print("back matter done")
