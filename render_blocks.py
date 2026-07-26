#!/usr/bin/env python3
"""
render_blocks.py - renders code listings and data tables to high-resolution PNG.

Word lays monospace text out with its own kerning and line breaking, which makes
columns in a code listing drift and long table cells wrap unpredictably. Drawing
both to an image instead guarantees that what the reader sees is exactly the
alignment that was intended.

Imported by build_report.py; also runnable on its own for a smoke test.
"""
import os
from PIL import Image, ImageDraw, ImageFont

BASE = os.path.dirname(os.path.abspath(__file__))
CODE_OUT = os.path.join(BASE, "blocks_code")
TAB_OUT = os.path.join(BASE, "blocks_tables")
os.makedirs(CODE_OUT, exist_ok=True)
os.makedirs(TAB_OUT, exist_ok=True)

# ---------------------------------------------------------------- appearance --
CODE_BG = (247, 248, 250)
CODE_FG = (26, 32, 44)
GUTTER_BG = (233, 236, 241)
GUTTER_FG = (140, 149, 165)
BORDER = (198, 204, 214)
COMMENT = (94, 129, 92)
KEYWORD = (140, 60, 150)
STRING = (150, 74, 40)
CALL = (30, 84, 160)

HDR_BG = (220, 227, 239)
GRID = (168, 176, 190)
INK = (25, 32, 51)

CODE_FS = 25
TAB_FS = 25
PAD = 18
LEAD = 9

KEYWORDS = {
    'static', 'void', 'int', 'char', 'const', 'struct', 'return', 'if', 'else',
    'for', 'while', 'do', 'break', 'continue', 'sizeof', 'unsigned', 'long',
    'size_t', 'uint32_t', 'uint16_t', 'uint8_t', 'pid_t', 'uid_t', 'gid_t',
    'ssize_t', '_Atomic', 'volatile', 'enum', 'switch', 'case', 'default',
    'goto', 'double', 'float', 'short', 'signed', 'union', 'typedef', 'extern',
}


def _font(paths, size):
    for p in paths:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


MONO = _font([r"C:\Windows\Fonts\consola.ttf", r"C:\Windows\Fonts\cour.ttf"], CODE_FS)
MONO_B = _font([r"C:\Windows\Fonts\consolab.ttf", r"C:\Windows\Fonts\courbd.ttf"], CODE_FS)
MONO_SM = _font([r"C:\Windows\Fonts\consola.ttf"], CODE_FS - 4)
SERIF = _font([r"C:\Windows\Fonts\times.ttf", r"C:\Windows\Fonts\arial.ttf"], TAB_FS)
SERIF_B = _font([r"C:\Windows\Fonts\timesbd.ttf", r"C:\Windows\Fonts\arialbd.ttf"], TAB_FS)
TABMONO = _font([r"C:\Windows\Fonts\consola.ttf"], TAB_FS - 2)


# ------------------------------------------------------------- code listings --

def _tokens(line):
    """Split a source line into (text, colour) runs. Deliberately simple: enough
    to make the structure readable without pretending to be a real parser."""
    s = line
    stripped = s.strip()
    if stripped.startswith('/*') or stripped.startswith('*') or \
       stripped.startswith('//'):
        return [(s, COMMENT)]
    if stripped.startswith('#'):
        return [(s, KEYWORD)]

    out = []
    i = 0
    buf = ''
    while i < len(s):
        ch = s[i]
        if ch == '"':
            if buf:
                out.append((buf, None)); buf = ''
            j = i + 1
            while j < len(s):
                if s[j] == '\\':
                    j += 2; continue
                if s[j] == '"':
                    j += 1; break
                j += 1
            out.append((s[i:j], STRING))
            i = j
            continue
        if ch == '/' and i + 1 < len(s) and s[i + 1] == '*':
            if buf:
                out.append((buf, None)); buf = ''
            out.append((s[i:], COMMENT))
            return out
        buf += ch
        i += 1
    if buf:
        out.append((buf, None))

    # second pass: colour identifiers inside the plain runs
    final = []
    for text, col in out:
        if col is not None:
            final.append((text, col)); continue
        word = ''
        for ch in text:
            if ch.isalnum() or ch == '_':
                word += ch
            else:
                if word:
                    final.append((word, KEYWORD if word in KEYWORDS else
                                  (CALL if ch == '(' else None)))
                    word = ''
                final.append((ch, None))
        if word:
            final.append((word, KEYWORD if word in KEYWORDS else None))
    return final


def render_code(lines, out_name, numbers=True):
    """Draw a code listing. Tabs are already expanded by the caller."""
    lines = [l.rstrip('\n') for l in lines]
    while lines and not lines[-1].strip():
        lines.pop()

    tmp = Image.new("RGB", (8, 8))
    d0 = ImageDraw.Draw(tmp)
    cw = d0.textlength("M", font=MONO)
    widest = max((d0.textlength(l, font=MONO) for l in lines), default=100)

    gut = int(cw * (len(str(len(lines))) + 2)) if numbers else 0
    lh = CODE_FS + LEAD
    W = int(gut + widest + PAD * 2 + 8)
    H = int(lh * len(lines) + PAD * 2)

    img = Image.new("RGB", (W, H), CODE_BG)
    dr = ImageDraw.Draw(img)
    if gut:
        dr.rectangle([0, 0, gut, H], fill=GUTTER_BG)
        dr.line([gut, 0, gut, H], fill=BORDER, width=2)

    y = PAD
    for n, ln in enumerate(lines, start=1):
        if numbers:
            num = str(n)
            tw = dr.textlength(num, font=MONO_SM)
            dr.text((gut - int(cw * 0.9) - tw, y + 2), num, font=MONO_SM,
                    fill=GUTTER_FG)
        x = gut + PAD
        for text, col in _tokens(ln):
            bold = col is KEYWORD
            f = MONO_B if bold else MONO
            dr.text((x, y), text, font=f, fill=col or CODE_FG)
            x += dr.textlength(text, font=f)
        y += lh

    dr.rectangle([0, 0, W - 1, H - 1], outline=BORDER, width=2)
    path = os.path.join(CODE_OUT, out_name)
    img.save(path, "PNG", optimize=True)
    return path, W, H


# ---------------------------------------------------------------- data tables --

def _wrap(draw, text, font, max_w):
    words = text.split(' ')
    lines, cur = [], ''
    for w in words:
        trial = (cur + ' ' + w).strip()
        if cur and draw.textlength(trial, font=font) > max_w:
            lines.append(cur); cur = w
        else:
            cur = trial
    if cur:
        lines.append(cur)
    return lines or ['']


def render_table(headers, rows, widths, out_name, total_px=1680):
    """Draw a bordered table. widths are relative column weights."""
    tmp = Image.new("RGB", (8, 8))
    d0 = ImageDraw.Draw(tmp)

    tot = float(sum(widths))
    colpx = [max(90, int(total_px * (w / tot))) for w in widths]
    total_px = sum(colpx)

    cellpad = 12
    lh = TAB_FS + 8

    def cell_font(v):
        # Monospace only when the whole cell is one backticked token; a cell that
        # mixes prose and code renders as prose with the markers stripped.
        return (TABMONO if (v.startswith('`') and v.endswith('`')
                            and v.count('`') == 2) else SERIF)

    def clean(v):
        return v.replace('`', '')

    # measure row heights
    hdr_lines = [_wrap(d0, h, SERIF_B, colpx[i] - cellpad * 2)
                 for i, h in enumerate(headers)]
    hdr_h = max(len(x) for x in hdr_lines) * lh + cellpad
    body_h = []
    wrapped_rows = []
    for row in rows:
        wr = [_wrap(d0, clean(v), cell_font(v), colpx[i] - cellpad * 2)
              for i, v in enumerate(row)]
        wrapped_rows.append(wr)
        body_h.append(max(len(x) for x in wr) * lh + cellpad)

    W = total_px + 2
    H = hdr_h + sum(body_h) + 2

    img = Image.new("RGB", (W, H), (255, 255, 255))
    dr = ImageDraw.Draw(img)

    # header band
    dr.rectangle([0, 0, W, hdr_h], fill=HDR_BG)

    # text
    y = 0
    xs = [0]
    for c in colpx:
        xs.append(xs[-1] + c)

    for i, wl in enumerate(hdr_lines):
        ty = y + cellpad // 2
        for line in wl:
            dr.text((xs[i] + cellpad, ty), line, font=SERIF_B, fill=INK)
            ty += lh
    y += hdr_h

    for r, wr in enumerate(wrapped_rows):
        for i, wl in enumerate(wr):
            f = cell_font(rows[r][i])
            ty = y + cellpad // 2
            for line in wl:
                dr.text((xs[i] + cellpad, ty), line, font=f, fill=INK)
                ty += lh
        y += body_h[r]

    # grid
    y = 0
    dr.line([0, 0, W, 0], fill=GRID, width=2)
    dr.line([0, hdr_h, W, hdr_h], fill=GRID, width=2)
    y = hdr_h
    for h in body_h:
        y += h
        dr.line([0, y, W, y], fill=GRID, width=1)
    for x in xs:
        dr.line([x, 0, x, H], fill=GRID, width=1)
    dr.rectangle([0, 0, W - 1, H - 1], outline=GRID, width=2)

    path = os.path.join(TAB_OUT, out_name)
    img.save(path, "PNG", optimize=True)
    return path, W, H


if __name__ == "__main__":
    p, w, h = render_code([
        "static void drop_privileges_permanently(const char *svc_user)",
        "{",
        "    /* gid before uid, or the authority to change gid is already gone. */",
        "    if (setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0)",
        '        die("setresgid(%d)", (int)pw->pw_gid);',
        "}",
    ], "_smoke_code.png")
    print("code :", p, w, h)
    p, w, h = render_table(
        ["Indicator", "Before the drop", "After the drop"],
        [["`Uid:` in `/proc/<pid>/status`", "`0 0 0 0`", "`999 999 999 999`"],
         ["Supplementary groups", "root's groups", "none"]],
        [2.0, 1.9, 2.0], "_smoke_table.png")
    print("table:", p, w, h)
