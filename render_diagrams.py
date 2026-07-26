#!/usr/bin/env python3
"""
render_diagrams.py - draws the architecture and lifecycle diagrams used in the
report. Output is high-resolution PNG on a white background so the diagrams stay
legible when printed.

Usage: python render_diagrams.py
"""
import os
import math
from PIL import Image, ImageDraw, ImageFont

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "diagrams")
os.makedirs(OUT, exist_ok=True)

S = 2                                     # supersampling factor for crisp edges

INK = (25, 32, 51)
MUTE = (104, 116, 143)
LINE = (150, 162, 186)
WHITE = (255, 255, 255)
RED = (198, 40, 40)
RED_BG = (253, 236, 234)
GREEN = (27, 122, 62)
GREEN_BG = (232, 246, 236)
BLUE = (24, 84, 168)
BLUE_BG = (233, 240, 252)
AMBER = (166, 106, 0)
AMBER_BG = (255, 246, 227)
GREY_BG = (243, 245, 249)
PURPLE = (99, 60, 168)
PURPLE_BG = (242, 237, 252)


def font(sz, bold=False):
    cands = ([r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"]
             if bold else
             [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"])
    for c in cands:
        if os.path.exists(c):
            return ImageFont.truetype(c, sz * S)
    return ImageFont.load_default()


def mono(sz, bold=False):
    c = r"C:\Windows\Fonts\consolab.ttf" if bold else r"C:\Windows\Fonts\consola.ttf"
    if os.path.exists(c):
        return ImageFont.truetype(c, sz * S)
    return font(sz, bold)


class Canvas:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.img = Image.new("RGB", (w * S, h * S), WHITE)
        self.d = ImageDraw.Draw(self.img)

    def box(self, x, y, w, h, fill=GREY_BG, outline=LINE, width=2, radius=10):
        self.d.rounded_rectangle([x * S, y * S, (x + w) * S, (y + h) * S],
                                 radius=radius * S, fill=fill,
                                 outline=outline, width=width * S)

    def text(self, x, y, s, f, fill=INK, anchor="la"):
        self.d.text((x * S, y * S), s, font=f, fill=fill, anchor=anchor)

    def ctext(self, cx, y, s, f, fill=INK):
        self.d.text((cx * S, y * S), s, font=f, fill=fill, anchor="ma")

    def line(self, x1, y1, x2, y2, fill=LINE, width=2, dash=None):
        if not dash:
            self.d.line([x1 * S, y1 * S, x2 * S, y2 * S], fill=fill,
                        width=width * S)
            return
        total = math.hypot(x2 - x1, y2 - y1)
        if total == 0:
            return
        ux, uy = (x2 - x1) / total, (y2 - y1) / total
        pos = 0.0
        on = True
        while pos < total:
            seg = min(dash, total - pos)
            if on:
                self.d.line([(x1 + ux * pos) * S, (y1 + uy * pos) * S,
                             (x1 + ux * (pos + seg)) * S,
                             (y1 + uy * (pos + seg)) * S],
                            fill=fill, width=width * S)
            pos += seg
            on = not on

    def arrow(self, x1, y1, x2, y2, fill=LINE, width=2, head=9, dash=None,
              label=None, lf=None, lcol=None, lside=1):
        self.line(x1, y1, x2, y2, fill, width, dash)
        ang = math.atan2(y2 - y1, x2 - x1)
        for a in (ang + 2.6, ang - 2.6):
            self.d.line([x2 * S, y2 * S,
                         (x2 + head * math.cos(a)) * S,
                         (y2 + head * math.sin(a)) * S],
                        fill=fill, width=width * S)
        if label:
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            f = lf or font(11)
            tw = self.d.textlength(label, font=f) / S
            pad = 5
            bx0, by0 = mx - tw / 2 - pad, my - 11 * lside - 9
            self.d.rectangle([bx0 * S, by0 * S, (bx0 + tw + 2 * pad) * S,
                              (by0 + 19) * S], fill=WHITE)
            self.d.text((mx * S, (by0 + 2) * S), label, font=f,
                        fill=lcol or MUTE, anchor="ma")

    def save(self, name):
        p = os.path.join(OUT, name)
        self.img.resize((self.w, self.h), Image.LANCZOS).save(p, "PNG",
                                                             optimize=True)
        print(f"  {name:34s} {self.w}x{self.h}")


# ---------------------------------------------------------------------------
# Diagram 1 - Task 1 architecture
# ---------------------------------------------------------------------------
def diagram1():
    c = Canvas(1500, 900)
    f_t = font(21, True)
    f_h = font(15, True)
    f_b = font(13)
    f_m = mono(12)
    f_s = font(11)

    c.ctext(750, 22, "Privilege-Separated Authentication Service: Process and Data Boundaries", f_t)
    c.ctext(750, 52, "Two distinct executables, one trust boundary, and a secret that never crosses the socket", f_s, MUTE)

    # trust boundary
    c.line(750, 95, 750, 800, RED, 3, dash=11)
    c.d.rectangle([(640) * S, (86) * S, (860) * S, (112) * S], fill=RED_BG)
    c.ctext(750, 90, "TRUST BOUNDARY", f_h, RED)

    # frontend column
    c.box(70, 130, 560, 105, BLUE_BG, BLUE, 2)
    c.ctext(350, 144, "frontend  (untrusted input)", f_h, BLUE)
    c.ctext(350, 172, "Owns the terminal, parses whatever the user types,", f_b)
    c.ctext(350, 194, "holds no credential data, keeps no privilege.", f_b)
    c.ctext(350, 214, "final identity:  uid 997 (authclient)", f_m, BLUE)

    # backend column
    c.box(870, 130, 560, 105, GREEN_BG, GREEN, 2)
    c.ctext(1150, 144, "backend  (privileged validator)", f_h, GREEN)
    c.ctext(1150, 172, "Reads the credential store while root, then drops", f_b)
    c.ctext(1150, 194, "permanently. Never touches the terminal.", f_b)
    c.ctext(1150, 214, "final identity:  uid 999 (authsvc)", f_m, GREEN)

    # fork/execve
    c.box(250, 275, 400, 62, AMBER_BG, AMBER, 2)
    c.ctext(450, 288, "fork()  then  execve(\"./backend\")", mono(13, True), AMBER)
    c.ctext(450, 312, "a new address space, then a different program image", f_s, MUTE)
    c.arrow(650, 306, 1150, 306, AMBER, 2, label="no memory is inherited past execve",
            lf=f_s, lcol=AMBER)
    c.arrow(1150, 306, 1150, 340, AMBER, 2)

    # credential store
    c.box(1000, 360, 430, 84, GREY_BG, LINE, 2)
    c.ctext(1215, 372, "/etc/authsvc/authdb", mono(13, True), INK)
    c.ctext(1215, 396, "mode 0600, owner root, salted iterated digests", f_s, MUTE)
    c.ctext(1215, 418, "read ONCE while euid = 0, then pinned with mlock()", f_s, GREEN)
    c.arrow(1150, 444, 1150, 480, GREEN, 2)

    # drop
    c.box(940, 490, 490, 96, GREEN_BG, GREEN, 2)
    c.ctext(1185, 500, "irreversible privilege drop", f_h, GREEN)
    c.ctext(1185, 524, "setgroups(0,NULL) -> setresgid() -> setresuid()", f_m, INK)
    c.ctext(1185, 546, "verified: geteuid(), /proc/self/status,", f_s, MUTE)
    c.ctext(1185, 566, "setresuid(0,0,0) must fail with EPERM", f_s, RED)

    # socket
    c.box(560, 620, 380, 92, PURPLE_BG, PURPLE, 2)
    c.ctext(750, 631, "UNIX domain socket", f_h, PURPLE)
    c.ctext(750, 656, "/run/authsvc/auth.sock  mode 0660", f_m, INK)
    c.ctext(750, 678, "carries: opcode, username, segment name, length", f_s, MUTE)
    c.ctext(750, 696, "SO_PEERCRED gives the kernel's own pid/uid/gid", f_s, PURPLE)

    c.arrow(350, 235, 350, 620, BLUE, 2)
    c.arrow(350, 620, 555, 655, BLUE, 2)
    c.arrow(1150, 586, 1150, 655, GREEN, 2)
    c.arrow(1150, 655, 945, 655, GREEN, 2)

    # shared memory
    c.box(140, 745, 800, 96, AMBER_BG, AMBER, 2)
    c.ctext(540, 756, "POSIX shared memory segment  /dev/shm/authsvc.<pid>", f_h, AMBER)
    c.ctext(540, 782, "owner authclient, group authsvc, mode 0660, mlock()ed so it can never reach swap", f_b)
    c.ctext(540, 804, "the plaintext password lives HERE and nowhere else; wiped with explicit_bzero()", f_b, RED)
    c.arrow(230, 745, 230, 240, AMBER, 2, dash=7)
    c.arrow(880, 745, 1050, 600, AMBER, 2, dash=7)

    c.save("diagram1_task1_architecture.png")


# ---------------------------------------------------------------------------
# Diagram 2 - Task 1 privilege lifecycle
# ---------------------------------------------------------------------------
def diagram2():
    c = Canvas(1500, 620)
    f_t = font(21, True)
    f_h = font(14, True)
    f_b = font(12)
    f_m = mono(11)
    f_s = font(11)

    c.ctext(750, 22, "Privilege Lifecycle of the Validator: Capability is Consumed Before Input is Parsed", f_t)
    c.ctext(750, 52, "Time flows left to right. The vertical position of the band shows the authority held.", f_s, MUTE)

    # authority bands
    c.d.rectangle([(90) * S, (110) * S, (1440) * S, (170) * S], fill=RED_BG)
    c.text(100, 118, "euid = 0   (full authority)", f_h, RED)
    c.d.rectangle([(90) * S, (330) * S, (1440) * S, (390) * S], fill=GREEN_BG)
    c.text(100, 338, "euid = 999  (no authority)", f_h, GREEN)

    stages = [
        ("1", "start", "execve by\nthe launcher", 175, True),
        ("2", "read secrets", "open authdb\nmlock() it", 375, True),
        ("3", "bind socket", "create + chown\nthe listener", 575, True),
        ("4", "DROP", "setgroups\nsetresgid\nsetresuid", 775, None),
        ("5", "verify", "/proc, EPERM\nre-check", 975, False),
        ("6", "serve", "accept() and\nparse input", 1200, False),
    ]
    prev = None
    for num, title, body, x, priv in stages:
        y = 110 if priv else (330 if priv is False else 215)
        col = RED if priv else (GREEN if priv is False else AMBER)
        bg = RED_BG if priv else (GREEN_BG if priv is False else AMBER_BG)
        w = 150
        c.box(x - w / 2, y - 78, w, 70, bg, col, 2)
        c.ctext(x, y - 72, f"{num}. {title}", f_h, col)
        yy = y - 48
        for ln in body.split("\n"):
            c.ctext(x, yy, ln, f_m, INK)
            yy += 15
        if prev:
            c.arrow(prev[0] + 78, prev[1], x - 78, y - 43, MUTE, 2)
        prev = (x - w / 2, y - 43)

    c.box(600, 415, 350, 56, AMBER_BG, AMBER, 2)
    c.ctext(775, 426, "the point of no return", f_h, AMBER)
    c.ctext(775, 448, "real = effective = saved uid, so nothing can climb back", f_s, INK)
    c.arrow(775, 258, 775, 412, AMBER, 2)

    c.box(90, 505, 1350, 86, GREY_BG, LINE, 2)
    c.ctext(765, 515, "Why the order is the whole design", f_h, INK)
    c.ctext(765, 540, "Stages 2 and 3 need authority, so they happen first. Stage 6 is the only stage that touches attacker-influenced", f_b)
    c.ctext(765, 560, "data, and by then the authority is gone. A bug in the parser therefore yields uid 999, not uid 0.", f_b)

    c.save("diagram2_task1_privilege_timeline.png")


# ---------------------------------------------------------------------------
# Diagram 3 - Task 2 sandbox architecture
# ---------------------------------------------------------------------------
def diagram3():
    c = Canvas(1500, 900)
    f_t = font(21, True)
    f_h = font(15, True)
    f_b = font(12)
    f_m = mono(12)
    f_s = font(11)

    c.ctext(750, 22, "User-Space Sandbox: Four Supervisor Threads Observing One Untrusted Process", f_t)
    c.ctext(750, 52, "The monitored program is never asked to co-operate; every fact is read from the kernel", f_s, MUTE)

    # supervisor
    c.box(60, 100, 780, 470, BLUE_BG, BLUE, 2)
    c.ctext(450, 112, "SUPERVISOR PROCESS  (sandbox)", f_h, BLUE)
    c.ctext(450, 136, "single address space, five threads", f_s, MUTE)

    threads = [
        ("main thread", "parses the policy, forks the child,\njoins every worker, prints the report", 165, PURPLE, PURPLE_BG),
        ("sampler", "reads /proc/<pid>/stat every 50 ms and\npublishes cpu, rss and task count", 255, GREEN, GREEN_BG),
        ("watchdog", "compares that state against the policy\nand escalates SIGTERM then SIGKILL", 345, AMBER, AMBER_BG),
        ("reaper", "blocks in waitpid() so the true exit\nstatus and signal are captured once", 435, RED, RED_BG),
    ]
    for name, body, y, col, bg in threads:
        c.box(85, y, 480, 78, bg, col, 2)
        c.ctext(325, y + 8, name, f_h, col)
        yy = y + 32
        for ln in body.split("\n"):
            c.ctext(325, yy, ln, f_b, INK)
            yy += 18

    c.box(590, 255, 230, 260, WHITE, LINE, 2)
    c.ctext(705, 266, "shared state", f_h, INK)
    c.ctext(705, 290, "_Atomic long cpu_ticks", mono(11), INK)
    c.ctext(705, 310, "_Atomic long rss_kb", mono(11), INK)
    c.ctext(705, 330, "_Atomic long threads", mono(11), INK)
    c.ctext(705, 350, "_Atomic int child_alive", mono(11), INK)
    c.ctext(705, 370, "_Atomic int term_sent", mono(11), INK)
    c.ctext(705, 398, "atomics, not volatile:", f_s, RED)
    c.ctext(705, 416, "increment must be", f_s, RED)
    c.ctext(705, 434, "indivisible, and CAS", f_s, RED)
    c.ctext(705, 452, "elects one escalator", f_s, RED)
    c.ctext(705, 480, "verdict[] guarded by", f_s, MUTE)
    c.ctext(705, 496, "a pthread_mutex", f_s, MUTE)

    c.arrow(565, 294, 588, 300, GREEN, 2)
    c.arrow(588, 360, 565, 372, AMBER, 2)
    c.arrow(565, 462, 588, 440, RED, 2)

    # logger
    c.box(85, 505, 480, 52, GREY_BG, LINE, 2)
    c.ctext(325, 514, "logger  -  serialises the trace to stdout and to logs/*.log", f_b, INK)
    c.ctext(325, 534, "one pthread_mutex keeps interleaved lines intact", f_s, MUTE)

    # child
    c.box(900, 150, 540, 250, RED_BG, RED, 2)
    c.ctext(1170, 162, "UNTRUSTED CHILD PROCESS", f_h, RED)
    c.ctext(1170, 188, "fork() then execve(target)", f_m, INK)
    c.ctext(1170, 214, "own process group, so signals reach the whole subtree", f_b)
    c.ctext(1170, 240, "limits applied before execve and unraisable afterwards:", f_b)
    c.ctext(1170, 264, "RLIMIT_CPU   RLIMIT_AS   RLIMIT_NPROC", mono(11), INK)
    c.ctext(1170, 284, "RLIMIT_FSIZE   RLIMIT_CORE=0   NO_NEW_PRIVS", mono(11), INK)
    c.ctext(1170, 312, "optionally setresuid() to an unprivileged account,", f_b, GREEN)
    c.ctext(1170, 332, "which is what turns resource control into containment", f_b, GREEN)
    c.ctext(1170, 362, "it holds no handle on any of the machinery above", f_b, RED)

    # kernel
    c.box(900, 440, 540, 130, GREY_BG, LINE, 2)
    c.ctext(1170, 452, "KERNEL", f_h, INK)
    c.ctext(1170, 478, "/proc/<pid>/stat   utime, stime, num_threads, rss", mono(11), INK)
    c.ctext(1170, 500, "signals            SIGTERM catchable, SIGKILL not", mono(11), INK)
    c.ctext(1170, 522, "waitpid()          authoritative exit disposition", mono(11), INK)
    c.ctext(1170, 546, "the supervisor trusts only this, never the target", f_s, MUTE)

    c.arrow(900, 490, 570, 294, GREEN, 2, dash=7, label="observe", lf=f_s, lcol=GREEN)
    c.arrow(570, 372, 898, 300, AMBER, 2, label="signal the process group", lf=f_s, lcol=AMBER)

    # bottom
    c.box(60, 605, 1380, 100, GREY_BG, LINE, 2)
    c.ctext(750, 616, "Why observation and enforcement must be external", f_h, INK)
    c.ctext(750, 642, "A target that reports its own usage can lie; a target asked to stop can refuse. The sig_ignorer test does exactly that:", f_b)
    c.ctext(750, 662, "it catches SIGTERM, prints that it is ignoring it, and keeps running. Only SIGKILL, which the kernel delivers without", f_b)
    c.ctext(750, 682, "consulting the process, removes it. Enforcement therefore lives entirely outside the sandboxed address space.", f_b)

    c.box(60, 725, 1380, 150, WHITE, LINE, 2)
    c.ctext(750, 736, "Defence in depth: three independent layers", f_h, INK)
    layers = [
        ("layer 1  kernel resource limits", "applied pre-execve, cannot be raised without CAP_SYS_RESOURCE; hold even if every thread stalls", GREEN),
        ("layer 2  external policy watchdog", "wall-clock and CPU deadlines measured by the supervisor's own clock, independent of the target", AMBER),
        ("layer 3  privilege separation", "the child runs as an account that owns nothing, so what it may reach is bounded, not just what it consumes", BLUE),
    ]
    yy = 764
    for name, body, col in layers:
        c.d.rectangle([(85) * S, yy * S, (95) * S, (yy + 30) * S], fill=col)
        c.text(110, yy, name, f_h, col)
        c.text(430, yy + 3, body, f_b, INK)
        yy += 36

    c.save("diagram3_task2_architecture.png")


# ---------------------------------------------------------------------------
# Diagram 4 - Task 2 termination escalation
# ---------------------------------------------------------------------------
def diagram4():
    c = Canvas(1500, 640)
    f_t = font(21, True)
    f_h = font(14, True)
    f_b = font(12)
    f_m = mono(11)
    f_s = font(11)

    c.ctext(750, 22, "Termination Policy as a State Machine: Graceful First, Then Unconditional", f_t)
    c.ctext(750, 52, "Measured against the sig_ignorer test binary, which catches every signal it is allowed to catch", f_s, MUTE)

    c.box(60, 110, 250, 92, GREEN_BG, GREEN, 2)
    c.ctext(185, 122, "RUNNING", f_h, GREEN)
    c.ctext(185, 148, "sampler polling", f_b)
    c.ctext(185, 168, "/proc every 50 ms", f_m)

    c.box(430, 110, 280, 92, AMBER_BG, AMBER, 2)
    c.ctext(570, 122, "BREACH DETECTED", f_h, AMBER)
    c.ctext(570, 148, "wall / cpu / rss / tasks", f_b)
    c.ctext(570, 168, "compare_exchange elects", f_m)

    c.box(830, 110, 280, 92, AMBER_BG, AMBER, 2)
    c.ctext(970, 122, "SIGTERM SENT", f_h, AMBER)
    c.ctext(970, 148, "kill(-pgid, SIGTERM)", f_m)
    c.ctext(970, 168, "grace period begins", f_b)

    c.box(1215, 110, 225, 92, GREEN_BG, GREEN, 2)
    c.ctext(1327, 122, "EXITED", f_h, GREEN)
    c.ctext(1327, 148, "reaper records", f_b)
    c.ctext(1327, 168, "WIFEXITED status", f_m)

    c.box(830, 300, 280, 92, RED_BG, RED, 2)
    c.ctext(970, 312, "SIGKILL SENT", f_h, RED)
    c.ctext(970, 338, "kill(-pgid, SIGKILL)", f_m)
    c.ctext(970, 358, "cannot be refused", f_b, RED)

    c.box(1215, 300, 225, 92, RED_BG, RED, 2)
    c.ctext(1327, 312, "KILLED", f_h, RED)
    c.ctext(1327, 338, "WIFSIGNALED", f_m)
    c.ctext(1327, 358, "signal 9", f_b, RED)

    c.arrow(310, 156, 428, 156, MUTE, 2, label="policy exceeded", lf=f_s)
    c.arrow(710, 156, 828, 156, MUTE, 2)
    c.arrow(1110, 140, 1213, 140, GREEN, 2, label="exits in time", lf=f_s, lcol=GREEN)
    c.arrow(970, 202, 970, 298, RED, 2)
    c.text(985, 235, "grace period elapsed and", f_b, RED)
    c.text(985, 255, "the child is still alive", f_b, RED)
    c.arrow(1110, 346, 1213, 346, RED, 2)

    c.line(185, 202, 185, 250, GREEN, 2)
    c.arrow(185, 250, 1300, 250, GREEN, 2, dash=8,
            label="finishes on its own: no signal is ever sent (the benign case)",
            lf=f_s, lcol=GREEN)
    c.arrow(1300, 250, 1300, 202, GREEN, 2)

    c.box(60, 430, 1380, 190, WHITE, LINE, 2)
    c.ctext(750, 441, "Observed transitions, taken from the captured logs", f_h, INK)
    rows = [
        ("benign", "RUNNING -> EXITED", "no signal issued; status 0 after 1.00 s", GREEN),
        ("cpu_hog", "RUNNING -> BREACH -> SIGTERM -> EXITED", "CPU budget 1.05 s > 1.00 s; died to signal 15", AMBER),
        ("mem_hog", "RUNNING -> BREACH -> SIGTERM -> EXITED", "resident 38 528 kB > 32 768 kB; died to signal 15", AMBER),
        ("sig_ignorer", "RUNNING -> BREACH -> SIGTERM -> SIGKILL -> KILLED", "ignored SIGTERM for 600 ms; died to signal 9", RED),
        ("fork_bomber", "RUNNING -> BREACH -> SIGTERM -> EXITED", "whole process group removed; 0 descendants left", AMBER),
    ]
    yy = 470
    for name, path, note, col in rows:
        c.d.rectangle([(85) * S, yy * S, (93) * S, (yy + 24) * S], fill=col)
        c.text(108, yy + 2, name, mono(12, True), col)
        c.text(255, yy + 2, path, mono(11), INK)
        c.text(900, yy + 2, note, f_b, MUTE)
        yy += 29

    c.save("diagram4_task2_escalation.png")


if __name__ == "__main__":
    print("Rendering diagrams:")
    diagram1()
    diagram2()
    diagram3()
    diagram4()
    print("Done.")
