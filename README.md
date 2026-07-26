# ST5039CMD Programming and Operating Systems — Coursework CW1

Privilege separation in password validation, and a user-space malware analysis
sandbox. Both tasks are implemented in C against Linux system calls rather than
application-level abstractions, and every claim in the report is backed by output
captured from a live run.

**Platform used for all results:** Kali GNU/Linux (WSL2), GCC 15.2.0, GNU
Binutils 2.46.

---

## Repository layout

```
Task1/                    privilege-separated authentication service
  protocol.h              wire contract between the two processes
  backend.c               privileged validator; drops privilege permanently
  frontend.c              unprivileged input handler; fork + execve
  attacker.c              unauthorised peer, used for the refusal tests
  wipe_demo.c             memset vs explicit_bzero, for disassembly
  mkcred.c                credential store provisioning tool
  sha256.c / sha256.h     SHA-256, key stretching, constant-time compare
  Makefile                build, setup, demo, attack, disasm targets

Task2/                    user-space sandbox
  sandbox.c               supervisor: fork/execve + 4 monitoring threads
  test_binaries/          six purpose-built targets (see below)
  Makefile                build and evidence-suite targets

diagrams/                 architecture and lifecycle diagrams (PNG)
screenshots_real/         genuine terminal screenshots used in the report
screenshots/              the same runs typeset from text, for long output
evidence/                 one text transcript per scenario
logs/                     sandbox termination logs

capture_evidence.sh       reruns every scenario and writes evidence/
capture_screenshots.ps1   photographs a real terminal per scenario (Windows)
demo.sh                   prints a Kali prompt then runs the command
render_figures.py         evidence/*.txt  -> screenshots/*.png
render_diagrams.py        draws the four diagrams
build_report.py           assembles ST5039CMD_CW1_Report.docx
ST5039CMD_CW1_Report.docx the report
```

---

## Task 1 — Privilege separation in password validation

Two independent processes, **not threads**. The frontend handles all untrusted
input; the backend reads the credential store while privileged and then discards
that privilege irreversibly.

### How to interpret the design

The ordering is the design. The backend needs `euid == 0` for exactly two
things — reading `/etc/authsvc/authdb` (mode 0600, owner root) and binding its
listening socket — and both happen before it calls `setresuid(2)`. Every byte of
attacker-influenced input is parsed *after* the drop, so a defect in the parser
yields uid 999, which owns nothing.

Three points worth noticing when reading the code:

1. **The password never crosses the socket.** It is written into a POSIX shared
   memory segment (`shm_open` + `mmap` + `mlock`), and only the segment name and
   length are transmitted. The plaintext therefore lives in one nameable place
   that both sides can erase with `explicit_bzero(3)`.
2. **Peers are authorised before they are parsed**, using `SO_PEERCRED`. The
   kernel supplies the peer's pid/uid/gid, so they cannot be forged in the
   message. Tier 3 (executable image via `/proc/<pid>/exe`) reports itself
   *unavailable* rather than passing, because it needs `PTRACE_MODE_READ` which
   the validator lost by dropping privilege. That trade-off is discussed in
   Section 4 of the report.
3. **The drop is verified, not assumed.** `verify_drop()` performs two negative
   tests — regaining uid 0 must fail with `EPERM`, and reopening the credential
   file must fail with `EACCES` — and the process refuses to serve if either
   succeeds.

### Build and run

```bash
cd Task1
make all                      # builds with -Wall -Wextra -Wshadow, no warnings
sudo make setup               # creates authsvc + authclient, writes authdb 0600
sudo ./frontend               # interactive
sudo ./frontend --user alice --pass 'Str0ng!Passw0rd'    # scripted

# refusal paths
sudo ./frontend --user alice --pass wrong-guess          # DENIED
sudo ./frontend --user alice --pass '...' --hostile-opcode
sudo ./frontend --user alice --pass '...' --hostile-magic

# unauthorised peers, each refused by a different mechanism
sudo ./backend --peer-exe "$PWD/frontend" &
sudo ./attacker                                  # refused on uid   (tier 1)
sudo runuser -u authclient -- ./attacker         # refused on pid   (tier 2)
./attacker                                       # refused at connect(2), DAC

# the memory-clearing evidence
make disasm && grep -A4 '<naive_wipe>' wipe_demo.asm
```

### What the results show

| Scenario | Outcome |
|---|---|
| Correct credential | `GRANTED`, served by uid 999 |
| Wrong credential | `DENIED`, served by uid 999 |
| `OP_DUMPDB` opcode | `UNSUPPORTED_OPCODE` |
| Magic `0xdeadbeef` | `MALFORMED_REQUEST` |
| Attacker as root | `UNAUTHORISED_PEER` — refused on uid, message was well formed |
| Attacker as `authclient` | `UNAUTHORISED_PEER` — refused on process identity |
| Attacker as ordinary user | `EACCES` at `connect(2)` — never reaches the protocol |
| `setresuid(0,0,0)` after drop | `EPERM` |
| Reopen credential store after drop | `EACCES` |

`objdump` on `wipe_demo.o` at `-O2` shows `naive_wipe()` containing calls to
`snprintf` and `consume` only — the `memset` was deleted as a dead store
(CWE-14) — while `explicit_wipe()` retains all three calls.

---

## Task 2 — User-space malware analysis sandbox

### How to interpret the design

The monitored program takes no part in its own monitoring. It is never asked how
much CPU it used and never asked to stop. Everything the supervisor knows comes
from `/proc`; everything it enforces comes from signals and resource limits the
child cannot revoke.

Four worker threads, because the required operations block at different times:

| Thread | Role |
|---|---|
| `sampler` | polls `/proc/<pid>/stat` every 50 ms, publishes cpu/rss/tasks |
| `watchdog` | compares against policy, escalates `SIGTERM` then `SIGKILL` |
| `reaper` | blocks in `waitpid(2)` for the authoritative exit disposition |
| `logger` | serialises the trace under one mutex |

Shared state uses **C11 atomics, not `volatile`**. Run `./sandbox --race-demo`
to see why: four threads incrementing a `volatile long` 200,000 times each lose
roughly 55% of updates, while the `_Atomic` counter loses none.

Enforcement is layered so nothing is single-point: `RLIMIT_CPU`, `RLIMIT_AS`,
`RLIMIT_NPROC`, `RLIMIT_FSIZE`, `RLIMIT_CORE=0` and `PR_SET_NO_NEW_PRIVS` are
applied between `fork` and `execve` and cannot be raised afterwards, so they hold
even if every supervisor thread stalls.

### Build and run

```bash
cd Task2
make all
make tests            # runs the whole evidence suite into ../logs/
make race             # volatile vs _Atomic measurement

./sandbox --wall 2 --cpu 5 --grace 600 -- ./test_binaries/sig_ignorer
./sandbox --wall 3 --cpu 5 --drop-user sandboxee -- ./test_binaries/exfil_attempt
```

Options: `--wall <s> --cpu <s> --rss <kB> --tasks <n> --grace <ms> --sample <ms>
--drop-user <account> --log <file>`. Exit status is 2 when the policy had to
intervene, 0 otherwise.

### Test binaries and what each proves

| Binary | Behaviour | Proves |
|---|---|---|
| `benign` | prints, sleeps, exits 0 | the sandbox does not distort normal execution |
| `cpu_hog` | unbounded compute loop | CPU budget measured externally |
| `sig_ignorer` | catches and ignores `SIGTERM` | escalation to `SIGKILL` is necessary |
| `mem_hog` | allocates and touches pages | resident memory ceiling |
| `fork_bomber` | spawns 12 descendants | `kill(-pgid)` removes the whole subtree |
| `exfil_attempt` | probes secrets, writes 8 MiB | `RLIMIT_FSIZE`, and the authority gap |

### Observed results

| Target | Policy | Outcome |
|---|---|---|
| `benign` | wall 5 s, cpu 2 s | exited 0, no signal sent |
| `cpu_hog` | cpu 1 s | `SIGTERM` at 1.05 s observed CPU |
| `sig_ignorer` | wall 2 s, grace 600 ms | ignored `SIGTERM`, killed by signal 9, CPU 0.000 s |
| `mem_hog` | rss 32,768 kB | `SIGTERM` at 38,528 kB |
| `fork_bomber` | wall 3 s | subtree removed, 0 descendants surviving |
| `exfil_attempt` | supervisor as root | **read `/etc/shadow` successfully** |
| `exfil_attempt` | `--drop-user sandboxee` | every access refused with `EACCES` |

### The most important finding

The last two rows are the point of the whole task. With **every** timing and
resource control working correctly, the untrusted binary still read
`/etc/shadow`, the Task 1 credential store and `/proc/1/environ`. Resource limits
bound what a process may *consume*; they say nothing about what it may *reach*.
Only confining the child's identity closed that gap.

---

## Reproducing every figure in the report

```bash
cd Task1 && make all && sudo make setup && cd ..
cd Task2 && make all && cd ..
sudo ./capture_evidence.sh      # -> evidence/*.txt and logs/*.log
python render_figures.py        # -> screenshots/*.png
python render_diagrams.py       # -> diagrams/*.png
python build_report.py          # -> ST5039CMD_CW1_Report.docx
```

The screenshots in the report body were captured on Windows with
`capture_screenshots.ps1`, which opens a real console window per scenario, runs
the command, waits for a sentinel file confirming completion, then photographs
the window. The prompt visible in each image is printed by `demo.sh` immediately
before the command executes, so the command line shown is the command that
produced the output beneath it.

After opening the `.docx`, press **Ctrl+A** then **F9** to populate the Table of
Contents, List of Figures, List of Tables and page numbers.

---

## Cleaning up

```bash
cd Task1 && sudo make clean-all   # removes binaries, accounts, authdb, socket
cd Task2 && make clean
```

## Academic integrity

All source code, tests, diagrams and captured evidence in this repository are my
own work. Sources consulted are cited in APA 7th edition format in the
References section of the report.
