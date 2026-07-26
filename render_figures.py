#!/usr/bin/env python3
"""
render_figures.py - turns the captured terminal transcripts in evidence/ into
high-resolution figure images for the report.

The text is never edited: every character comes from the transcript files produced
by capture_evidence.sh on the Kali Linux host. Colouring and the highlight bands
are presentation only, applied by matching substrings, so that the lines carrying
the actual proof stand out to a reader.

Usage: python render_figures.py
"""
import os
import re
from PIL import Image, ImageDraw, ImageFont

BASE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(BASE, "evidence")
OUT = os.path.join(BASE, "screenshots")
os.makedirs(OUT, exist_ok=True)

# ---- appearance -------------------------------------------------------------
FS = 25                       # font size in px; large so the PNG stays crisp
PAD = 26
LINE_GAP = 7
CHROME_H = 46
BG = (17, 19, 27)
CHROME_BG = (32, 35, 47)
FG = (214, 220, 232)
BORDER = (58, 63, 80)

COL = {
    "cmd":     (126, 214, 255),   # shell command lines
    "proof":   (126, 231, 135),   # PROOF / GRANT
    "deny":    (255, 118, 118),   # DENY / ERROR / refused
    "warn":    (255, 199, 108),   # WATCHDOG / TEST / WARN
    "info":    (176, 184, 204),   # routine INFO
    "head":    (255, 255, 255),   # banners and section headings
    "dim":     (128, 136, 156),
    "key":     (198, 160, 246),   # syscalls / structural keywords
}

# Substrings that get a highlight band behind them, per figure.
HILITE = (
    "PROOF", "GRANT", "DENY", "POLICY BREACH", "EPERM", "boundary failure",
    "READABLE", "escalating to SIGKILL", "lost", "verdict",
    "Validator verdict", "RESULT:", "no call to memset", "is RETAINED",
    "has been DELETED", "blocked at connect", "0 descendants",
    "disposition", "NoNewPrivs", "VmLck", "Threads:",
)

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\lucon.ttf",
    r"C:\Windows\Fonts\cour.ttf",
]
BOLD_CANDIDATES = [
    r"C:\Windows\Fonts\consolab.ttf",
    r"C:\Windows\Fonts\courbd.ttf",
]


def load_font(paths, size):
    for p in paths:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


FONT = load_font(FONT_CANDIDATES, FS)
FONT_B = load_font(BOLD_CANDIDATES, FS)
FONT_UI = load_font(BOLD_CANDIDATES, 21)

NOISE = re.compile(r"screen size is bogus")

# Long transcript lines are soft-wrapped with a hanging indent so that a figure
# keeps a page-friendly aspect ratio instead of becoming unreadably wide.
WRAP_AT = 104


def soft_wrap(lines, width=WRAP_AT):
    out = []
    for l in lines:
        if len(l) <= width:
            out.append(l)
            continue
        indent = " " * (len(l) - len(l.lstrip()) + 4)
        cur = l
        first = True
        while len(cur) > width:
            cut = cur.rfind(" ", 0, width)
            if cut <= len(indent):
                cut = width
            out.append(cur[:cut])
            cur = (indent + cur[cut:].lstrip())
            first = False
        if cur.strip():
            out.append(cur)
    return out


def classify(line):
    """Pick a colour for a transcript line based on what it says."""
    s = line
    if s.startswith("$ ") or s.startswith("\\$") or s.startswith("gcc ") \
            or s.startswith("./") or s.startswith("== "):
        return COL["cmd"], True
    if "###" in s or s.startswith("===") or s.startswith("---") \
            or s.startswith("SANDBOX REPORT") or s.startswith(" SANDBOX"):
        return COL["head"], True
    if "PROOF" in s or "GRANT" in s or " granted" in s.lower():
        return COL["proof"], True
    if any(k in s for k in ("DENY", "ERROR", "FATAL", "blocked", "refused",
                            "EPERM", "Permission denied", "boundary failure",
                            "READABLE", "POLICY BREACH", "lost 4", "DENIED",
                            "MALFORMED", "UNAUTHORISED", "UNSUPPORTED")):
        return COL["deny"], True
    if any(k in s for k in ("WATCHDOG", "TEST ", "WARN", "SIGKILL", "SIGTERM",
                            "escalat")):
        return COL["warn"], True
    if any(k in s for k in ("setresuid", "setresgid", "setgroups", "execve",
                            "prctl", "explicit_bzero", "memset", "fork(",
                            "SO_PEERCRED", "mmap", "shm_open", "waitpid")):
        return COL["key"], False
    if s.startswith("[") and ("INFO" in s or "TRACE" in s or "SAMPLER" in s
                              or "REAPER" in s):
        return COL["info"], False
    return FG, False


def render(txt_path, out_path, title, max_lines=None, tail=False, rng=None):
    with open(txt_path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read().replace("\t", "    ").split("\n")

    lines = [l.rstrip() for l in raw if not NOISE.search(l)]
    while lines and lines[-1] == "":
        lines.pop()
    while lines and lines[0] == "":
        lines.pop(0)

    lines = soft_wrap(lines)

    if rng:
        a, b = rng
        lines = lines[a:b]

    if max_lines and len(lines) > max_lines:
        if tail:
            lines = ["    [ ... earlier output omitted ... ]"] + lines[-max_lines:]
        else:
            lines = lines[:max_lines] + ["    [ ... output continues ... ]"]

    # measure
    tmp = Image.new("RGB", (10, 10))
    d = ImageDraw.Draw(tmp)
    widest = 0
    for l in lines:
        w = d.textlength(l, font=FONT_B)
        widest = max(widest, w)
    widest = max(widest, d.textlength(title, font=FONT_UI) + 200)

    lh = FS + LINE_GAP
    W = int(widest) + PAD * 2 + 8
    H = CHROME_H + PAD * 2 + lh * len(lines)

    img = Image.new("RGB", (W, H), BG)
    dr = ImageDraw.Draw(img)

    # window chrome, so the figure reads as a captured terminal
    dr.rectangle([0, 0, W, CHROME_H], fill=CHROME_BG)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        cx = 22 + i * 26
        dr.ellipse([cx - 7, CHROME_H // 2 - 7, cx + 7, CHROME_H // 2 + 7], fill=c)
    tw = dr.textlength(title, font=FONT_UI)
    dr.text(((W - tw) / 2, CHROME_H // 2 - 11), title,
            font=FONT_UI, fill=(196, 204, 222))
    dr.line([0, CHROME_H, W, CHROME_H], fill=BORDER, width=2)

    y = CHROME_H + PAD
    for l in lines:
        colour, bold = classify(l)
        if any(h in l for h in HILITE):
            dr.rectangle([PAD - 10, y - 3, W - PAD + 10, y + FS + 3],
                         fill=(38, 43, 60))
            dr.rectangle([PAD - 10, y - 3, PAD - 6, y + FS + 3], fill=colour)
        dr.text((PAD, y), l, font=FONT_B if bold else FONT, fill=colour)
        y += lh

    dr.rectangle([0, 0, W - 1, H - 1], outline=BORDER, width=2)
    img.save(out_path, "PNG", optimize=True)
    print(f"  {os.path.basename(out_path):42s} {W}x{H}")
    return out_path


FIGURES = [
    # (evidence file, output name, terminal title, max_lines, tail)
    ("01_task1_build.txt",      "fig01_t1_build.png",        "root@kali: ~/cw1/Task1 — make all", None, False),
    ("02_task1_provision.txt",  "fig02_t1_provision.png",    "root@kali: ~/cw1/Task1 — make setup", None, False),
    ("03_t1_success.txt",       "fig03a_t1_drop.png",        "root@kali: ~/cw1/Task1 — startup and irreversible privilege drop", None, False, (0, 30)),
    ("03_t1_success.txt",       "fig03b_t1_verdict.png",     "root@kali: ~/cw1/Task1 — peer authorisation and verdict", None, False, (30, None)),
    ("04_t1_wrongpass.txt",     "fig04_t1_wrongpass.png",    "root@kali: ~/cw1/Task1 — incorrect credential", 24, True),
    ("05_t1_bad_opcode.txt",    "fig05_t1_opcode.png",       "root@kali: ~/cw1/Task1 — unsupported opcode refused", 22, True),
    ("06_t1_bad_magic.txt",     "fig06_t1_magic.png",        "root@kali: ~/cw1/Task1 — corrupt framing refused", 22, True),
    ("07_t1_attackers.txt",     "fig07_t1_attackers.png",    "root@kali: ~/cw1/Task1 — three unauthorised peers", None, False),
    ("08_t1_strace.txt",        "fig08_t1_strace.png",       "root@kali: ~/cw1/Task1 — strace of the privilege drop", None, False),
    ("09_t1_proc_evidence.txt", "fig09_t1_proc.png",         "root@kali: ~/cw1/Task1 — /proc verification", None, False),
    ("10_t1_disasm.txt",        "fig10_t1_disasm.png",       "root@kali: ~/cw1/Task1 — objdump: memset vs explicit_bzero", None, False),
    ("11_task2_build.txt",      "fig11_t2_build.png",        "root@kali: ~/cw1/Task2 — make all", None, False),
    ("12_t2_benign.txt",        "fig12_t2_benign.png",       "root@kali: ~/cw1/Task2 — benign control case", None, False),
    ("13_t2_cpu_hog.txt",       "fig13_t2_cpuhog.png",       "root@kali: ~/cw1/Task2 — CPU budget enforced", 26, True),
    ("14_t2_sig_ignorer.txt",   "fig14_t2_sigignorer.png",   "root@kali: ~/cw1/Task2 — SIGTERM ignored, SIGKILL escalation", 28, True),
    ("15_t2_mem_hog.txt",       "fig15_t2_memhog.png",       "root@kali: ~/cw1/Task2 — memory ceiling enforced", 26, True),
    ("16_t2_fork_bomber.txt",   "fig16_t2_forkbomber.png",   "root@kali: ~/cw1/Task2 — process group termination", 30, True),
    ("17_t2_exfil_root.txt",    "fig17_t2_exfil_root.png",   "root@kali: ~/cw1/Task2 — probe WITHOUT privilege separation", 24, False),
    ("18_t2_exfil_dropped.txt", "fig18_t2_exfil_drop.png",   "root@kali: ~/cw1/Task2 — probe WITH privilege separation", 24, False),
    ("19_t2_race.txt",          "fig19_t2_race.png",         "root@kali: ~/cw1/Task2 — volatile vs _Atomic", None, False),
    ("20_t2_threads.txt",       "fig20_t2_threads.png",      "root@kali: ~/cw1/Task2 — supervisor thread inventory", None, False),
    ("21_t2_logfile.txt",       "fig21_t2_logfile.png",      "root@kali: ~/cw1 — persisted termination log", 26, True),
]

if __name__ == "__main__":
    print("Rendering figures from real captured transcripts:")
    for spec in FIGURES:
        src, dst, title, ml, tail = spec[:5]
        rng = spec[5] if len(spec) > 5 else None
        p = os.path.join(EV, src)
        if not os.path.exists(p):
            print(f"  MISSING {src}")
            continue
        render(p, os.path.join(OUT, dst), title, ml, tail, rng)
    print("Done.")
