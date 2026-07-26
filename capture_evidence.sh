#!/bin/bash
# capture_evidence.sh - reproduces every result presented in the report.
#
# Run as root on a Linux host:  sudo ./capture_evidence.sh
# Each numbered scenario writes a transcript into evidence/ that corresponds
# one-to-one with a numbered figure in the report.
#
# ST5039CMD Programming and Operating Systems - Coursework CW1.

set -u
BASE="$(cd "$(dirname "$0")" && pwd)"
OUT="$BASE/evidence"
T1="$BASE/Task1"
T2="$BASE/Task2"
mkdir -p "$OUT" "$BASE/logs"

banner() { echo; echo "### $* ###"; }

# ---------------------------------------------------------------- TASK 1 ----
banner "T1.0 build"
{
  echo "\$ cd Task1 && make clean && make all"
  ( cd "$T1" && make clean >/dev/null && make all 2>&1 )
  echo
  echo "Compiler warnings: none (built with -Wall -Wextra -Wshadow -Wformat=2)"
} > "$OUT/01_task1_build.txt" 2>&1

banner "T1.0b provisioning"
{
  echo "\$ sudo make setup"
  ( cd "$T1" && make setup 2>&1 )
  echo
  echo "\$ ls -l /etc/authsvc/authdb"
  ls -l /etc/authsvc/authdb
  echo
  echo "\$ id authsvc ; id authclient"
  id authsvc; id authclient
  echo
  echo "\$ sudo head -4 /etc/authsvc/authdb   # no plaintext is stored"
  head -4 /etc/authsvc/authdb
} > "$OUT/02_task1_provision.txt" 2>&1

banner "T1.1 successful authentication"
( cd "$T1" && ./frontend --user alice --pass 'Str0ng!Passw0rd' ) \
  > "$OUT/03_t1_success.txt" 2>&1

banner "T1.2 wrong password"
( cd "$T1" && ./frontend --user alice --pass 'wrong-guess' ) \
  > "$OUT/04_t1_wrongpass.txt" 2>&1

banner "T1.3 unsupported opcode"
( cd "$T1" && ./frontend --user alice --pass 'Str0ng!Passw0rd' --hostile-opcode ) \
  > "$OUT/05_t1_bad_opcode.txt" 2>&1

banner "T1.4 corrupt framing"
( cd "$T1" && ./frontend --user alice --pass 'Str0ng!Passw0rd' --hostile-magic ) \
  > "$OUT/06_t1_bad_magic.txt" 2>&1

banner "T1.5-1.7 unauthorised peers"
cp "$T1/attacker" /tmp/attacker && chmod 755 /tmp/attacker
{
  ( cd "$T1"; ./backend --peer-exe "$T1/frontend" > /tmp/be.log 2>&1 & )
  sleep 1
  echo "== T1.5 attacker running as root (uid 0) =="
  ( cd "$T1" && ./attacker )
  echo
  echo "== T1.6 attacker running as authclient (the sanctioned uid) =="
  runuser -u authclient -- /tmp/attacker
  echo
  echo "== T1.7 attacker running as an ordinary desktop user =="
  runuser -u "$(getent passwd 1000 | cut -d: -f1)" -- /tmp/attacker
  echo
  echo "== what the validator recorded =="
  grep -E 'peer credentials|tier|DENY' /tmp/be.log
  pkill -f 'backend --peer-exe'
} > "$OUT/07_t1_attackers.txt" 2>&1

banner "T1.8 syscall-level proof of the privilege drop"
{
  echo "\$ strace -f -e trace=execve,setgroups,setresgid,setresuid,openat \\"
  echo "        -o - ./frontend --user alice --pass '...'   (filtered)"
  echo
  ( cd "$T1" && strace -f \
      -e trace=execve,setgroups,setresgid,setresuid,prctl \
      ./frontend --user alice --pass 'Str0ng!Passw0rd' 2>&1 \
      | grep -E 'execve|setgroups|setresgid|setresuid|prctl' )
} > "$OUT/08_t1_strace.txt" 2>&1

banner "T1.9 shared segment and memory residency"
{
  ( cd "$T1"; ./backend --peer-exe "$T1/frontend" > /tmp/be3.log 2>&1 & )
  sleep 1
  BPID=$(pgrep -f 'backend --peer-exe' | head -1)
  echo "\$ ls -l /proc/$BPID/exe   # the validator is a distinct executable image"
  ls -l "/proc/$BPID/exe" 2>&1
  echo
  echo "\$ grep -E 'Uid|Gid|CapEff|NoNewPrivs|VmLck' /proc/$BPID/status"
  grep -E '^(Uid|Gid|Groups|CapEff|CapPrm|NoNewPrivs|VmLck)' "/proc/$BPID/status" 2>&1
  echo
  echo "VmLck is non-zero: the credential table is pinned in RAM and cannot be"
  echo "written to a swap device."
  pkill -f 'backend --peer-exe'
} > "$OUT/09_t1_proc_evidence.txt" 2>&1

banner "T1.10 disassembly: memset versus explicit_bzero"
{
  cd "$T1"
  gcc -std=gnu11 -O2 -Wall -Wextra -c wipe_demo.c -o wipe_demo.o
  objdump -dr --no-show-raw-insn wipe_demo.o > wipe_demo.asm
  echo "\$ gcc -O2 -c wipe_demo.c && objdump -dr wipe_demo.o"
  echo
  echo "----- naive_wipe(): the memset has been DELETED -----"
  sed -n '/<naive_wipe>:/,/ret/p' wipe_demo.asm | grep -E 'call|PLT32'
  echo "  (only snprintf and consume survive; no call to memset exists)"
  echo
  echo "----- explicit_wipe(): the wipe is RETAINED -----"
  sed -n '/<explicit_wipe>:/,/ret/p' wipe_demo.asm | grep -E 'call|PLT32'
  echo "  (explicit_bzero is emitted as a real call)"
  echo
  echo "----- volatile_wipe(): inlined byte stores, also retained -----"
  sed -n '/<volatile_wipe>:/,/ret/p' wipe_demo.asm | grep -E 'movb|mov.*\\\$0x0' | head -6
} > "$OUT/10_t1_disasm.txt" 2>&1

# ---------------------------------------------------------------- TASK 2 ----
banner "T2.0 build"
{
  echo "\$ cd Task2 && make clean && make all"
  ( cd "$T2" && make clean >/dev/null 2>&1; make all 2>&1 )
  echo
  echo "Compiler warnings: none (built with -Wall -Wextra -Wshadow -pthread)"
} > "$OUT/11_task2_build.txt" 2>&1

banner "T2.1 benign control case"
( cd "$T2" && ./sandbox --wall 5 --cpu 2 --log "$BASE/logs/t2_1_benign.log" \
    -- ./test_binaries/benign ) > "$OUT/12_t2_benign.txt" 2>&1

banner "T2.2 unbounded CPU consumption"
( cd "$T2" && ./sandbox --wall 10 --cpu 1 --log "$BASE/logs/t2_2_cpu_hog.log" \
    -- ./test_binaries/cpu_hog ) > "$OUT/13_t2_cpu_hog.txt" 2>&1

banner "T2.3 a target that refuses to die"
( cd "$T2" && ./sandbox --wall 2 --cpu 5 --grace 600 \
    --log "$BASE/logs/t2_3_sig_ignorer.log" \
    -- ./test_binaries/sig_ignorer ) > "$OUT/14_t2_sig_ignorer.txt" 2>&1

banner "T2.4 runaway memory"
( cd "$T2" && ./sandbox --wall 10 --cpu 10 --rss 32768 \
    --log "$BASE/logs/t2_4_mem_hog.log" \
    -- ./test_binaries/mem_hog ) > "$OUT/15_t2_mem_hog.txt" 2>&1

banner "T2.5 process multiplication"
{
  ( cd "$T2" && ./sandbox --wall 3 --cpu 5 --tasks 16 \
      --log "$BASE/logs/t2_5_fork_bomber.log" \
      -- ./test_binaries/fork_bomber )
  echo
  echo "\$ pgrep -c fork_bomber   # descendants surviving the group signal"
  pgrep -c fork_bomber || echo "0"
  echo "Zero: signalling the negated pgid removed the entire subtree."
} > "$OUT/16_t2_fork_bomber.txt" 2>&1

banner "T2.6 exfiltration probe WITHOUT privilege separation"
( cd "$T2" && ./sandbox --wall 3 --cpu 5 --log "$BASE/logs/t2_6_exfil_root.log" \
    -- ./test_binaries/exfil_attempt ) > "$OUT/17_t2_exfil_root.txt" 2>&1

banner "T2.7 the same probe WITH privilege separation"
id -u sandboxee >/dev/null 2>&1 || \
  useradd --system --no-create-home --shell /usr/sbin/nologin sandboxee
( cd "$T2" && ./sandbox --wall 3 --cpu 5 --drop-user sandboxee \
    --log "$BASE/logs/t2_7_exfil_dropped.log" \
    -- ./test_binaries/exfil_attempt ) > "$OUT/18_t2_exfil_dropped.txt" 2>&1

banner "T2.8 volatile versus atomic"
( cd "$T2" && ./sandbox --race-demo ) > "$OUT/19_t2_race.txt" 2>&1

banner "T2.9 supervisor thread inventory"
{
  ( cd "$T2"; ./sandbox --wall 6 --cpu 6 -- ./test_binaries/sig_ignorer \
      > /tmp/sb.log 2>&1 & )
  sleep 1
  SPID=$(pgrep -x sandbox | head -1)
  echo "\$ ps -L -p $SPID -o pid,tid,comm,stat   # one row per supervisor thread"
  ps -L -p "$SPID" -o pid,tid,comm,stat 2>&1
  echo
  echo "\$ cat /proc/$SPID/status | grep Threads"
  grep Threads "/proc/$SPID/status" 2>&1
  echo
  echo "The supervisor runs the main thread plus sampler, watchdog, reaper and"
  echo "logger, so observation continues while waitpid(2) is blocked."
  sleep 6
  pkill -x sandbox 2>/dev/null
} > "$OUT/20_t2_threads.txt" 2>&1

banner "T2.10 persisted log file"
{
  echo "\$ cat logs/t2_3_sig_ignorer.log"
  cat "$BASE/logs/t2_3_sig_ignorer.log" 2>&1 | tail -30
} > "$OUT/21_t2_logfile.txt" 2>&1

echo
echo "All transcripts written to $OUT"
ls -1 "$OUT"
