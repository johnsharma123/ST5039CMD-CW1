#!/usr/bin/env python3
"""
build_report.py - assembles the CW1 report as a Word document.

Typography follows the brief: Times New Roman throughout, 16 pt headings, 14 pt
sub-headings, 12 pt justified body text. Figures, tables and code listings are
numbered with Word SEQ fields so the List of Figures and List of Tables update
themselves, and the Table of Contents is a live field.

Usage: python build_report.py
"""
import os
from docx import Document
from docx.shared import Pt, Inches, RGBColor, Emu
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_BREAK
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

import render_blocks

BASE = os.path.dirname(os.path.abspath(__file__))
SHOTS = os.path.join(BASE, "screenshots_real")
DIAGS = os.path.join(BASE, "diagrams")
RENDER = os.path.join(BASE, "screenshots")
T1 = os.path.join(BASE, "Task1")
T2 = os.path.join(BASE, "Task2")

SERIF = "Times New Roman"
CODEFONT = "Consolas"
BODY = Pt(12)
H1 = Pt(16)
H2 = Pt(14)
H3 = Pt(12)

GITHUB = "https://github.com/johnsharma123/ST5039CMD-CW1"

doc = Document()

# ============================================================ helpers =========

def set_run(r, size=BODY, bold=False, italic=False, font=SERIF, color=None):
    r.font.name = font
    r.font.size = size
    r.bold = bold
    r.italic = italic
    if color:
        r.font.color.rgb = color
    rpr = r._element.get_or_add_rPr()
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts')
        rpr.append(rf)
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), font)
    return r


def style_base():
    st = doc.styles['Normal']
    st.font.name = SERIF
    st.font.size = BODY
    st.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    st.paragraph_format.space_after = Pt(8)
    st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    rpr = st.element.get_or_add_rPr()
    rf = OxmlElement('w:rFonts')
    for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
        rf.set(qn(a), SERIF)
    rpr.append(rf)

    for name, sz in (('Heading 1', H1), ('Heading 2', H2), ('Heading 3', H3)):
        s = doc.styles[name]
        s.font.name = SERIF
        s.font.size = sz
        s.font.bold = True
        s.font.color.rgb = RGBColor(0, 0, 0)
        s.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        s.paragraph_format.space_before = Pt(14 if name == 'Heading 1' else 10)
        s.paragraph_format.space_after = Pt(6)
        s.paragraph_format.keep_with_next = True
        rpr = s.element.get_or_add_rPr()
        rf = OxmlElement('w:rFonts')
        for a in ('w:ascii', 'w:hAnsi', 'w:cs', 'w:eastAsia'):
            rf.set(qn(a), SERIF)
        rpr.append(rf)


def p(text="", align='justify', size=BODY, bold=False, italic=False,
      space_after=8, space_before=0, font=SERIF, indent=None, style=None):
    par = doc.add_paragraph(style=style)
    amap = {'justify': WD_ALIGN_PARAGRAPH.JUSTIFY,
            'center': WD_ALIGN_PARAGRAPH.CENTER,
            'left': WD_ALIGN_PARAGRAPH.LEFT,
            'right': WD_ALIGN_PARAGRAPH.RIGHT}
    par.alignment = amap[align]
    par.paragraph_format.space_after = Pt(space_after)
    par.paragraph_format.space_before = Pt(space_before)
    if indent is not None:
        par.paragraph_format.left_indent = Inches(indent)
    if text:
        set_run(par.add_run(text), size=size, bold=bold, italic=italic, font=font)
    return par


def rich(segments, align='justify', space_after=8, indent=None):
    """segments = [(text, {bold/italic/size/font}), ...]"""
    par = doc.add_paragraph()
    par.alignment = (WD_ALIGN_PARAGRAPH.JUSTIFY if align == 'justify'
                     else WD_ALIGN_PARAGRAPH.LEFT)
    par.paragraph_format.space_after = Pt(space_after)
    if indent is not None:
        par.paragraph_format.left_indent = Inches(indent)
    for text, kw in segments:
        set_run(par.add_run(text), **kw)
    return par


def h(text, level=1):
    par = doc.add_heading(text, level=level)
    for r in par.runs:
        set_run(r, size={1: H1, 2: H2, 3: H3}[level], bold=True)
    return par


def bullet(text, bold_lead=None):
    par = doc.add_paragraph(style='List Bullet')
    par.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    par.paragraph_format.space_after = Pt(4)
    if bold_lead:
        set_run(par.add_run(bold_lead), bold=True)
    set_run(par.add_run(text))
    return par


def numbered(text):
    par = doc.add_paragraph(style='List Number')
    par.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    par.paragraph_format.space_after = Pt(4)
    set_run(par.add_run(text))
    return par


# Running counters. The number is written into the field's cached result as well
# as being computed by Word, so the document reads correctly straight away
# instead of showing "1" against every caption until the fields are refreshed.
SEQ = {'Figure': 0, 'Table': 0, 'Listing': 0}


def seq_next(kind):
    SEQ[kind] += 1
    return SEQ[kind]


def field(par, instr, cached="1", size=Pt(10)):
    """Insert a Word field (TOC, SEQ, PAGE...) with a pre-computed cached value."""
    r1 = par.add_run()
    fc = OxmlElement('w:fldChar'); fc.set(qn('w:fldCharType'), 'begin')
    r1._element.append(fc)
    r2 = par.add_run()
    it = OxmlElement('w:instrText'); it.set(qn('xml:space'), 'preserve')
    it.text = instr
    r2._element.append(it)
    r3 = par.add_run()
    fs = OxmlElement('w:fldChar'); fs.set(qn('w:fldCharType'), 'separate')
    r3._element.append(fs)
    r4 = par.add_run(str(cached))
    r5 = par.add_run()
    fe = OxmlElement('w:fldChar'); fe.set(qn('w:fldCharType'), 'end')
    r5._element.append(fe)
    for rr in (r1, r2, r3, r4, r5):
        set_run(rr, size=size)
    return par


def hyperlink(par, url, text, size=BODY, italic=False):
    part = par.part
    r_id = part.relate_to(
        url,
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
        is_external=True)
    link = OxmlElement('w:hyperlink')
    link.set(qn('r:id'), r_id)
    nr = OxmlElement('w:r')
    rpr = OxmlElement('w:rPr')
    rf = OxmlElement('w:rFonts')
    for a in ('w:ascii', 'w:hAnsi', 'w:cs'):
        rf.set(qn(a), SERIF)
    rpr.append(rf)
    sz = OxmlElement('w:sz'); sz.set(qn('w:val'), str(int(size.pt * 2))); rpr.append(sz)
    col = OxmlElement('w:color'); col.set(qn('w:val'), '0563C1'); rpr.append(col)
    u = OxmlElement('w:u'); u.set(qn('w:val'), 'single'); rpr.append(u)
    if italic:
        i = OxmlElement('w:i'); rpr.append(i)
    nr.append(rpr)
    t = OxmlElement('w:t'); t.set(qn('xml:space'), 'preserve'); t.text = text
    nr.append(t)
    link.append(nr)
    par._p.append(link)
    return par


FIGN = {}
TABN = {}
LSTN = {}


def figure(imgpath, caption, key=None, width=6.4):
    """Insert an image, centred, followed by an auto-numbered caption."""
    if not os.path.exists(imgpath):
        print("  MISSING IMAGE:", imgpath)
        return
    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.space_before = Pt(6)
    par.paragraph_format.space_after = Pt(2)
    par.add_run().add_picture(imgpath, width=Inches(width))

    cap = doc.add_paragraph(style='Caption')
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(12)
    set_run(cap.add_run("Figure "), size=Pt(10), bold=True)
    field(cap, r' SEQ Figure \* ARABIC ', seq_next('Figure'))
    set_run(cap.add_run(": " + caption), size=Pt(10))
    if key:
        FIGN[key] = SEQ['Figure']
    return cap


def table_caption(caption, key=None):
    cap = doc.add_paragraph(style='Caption')
    cap.alignment = WD_ALIGN_PARAGRAPH.LEFT
    cap.paragraph_format.space_before = Pt(8)
    cap.paragraph_format.space_after = Pt(4)
    set_run(cap.add_run("Table "), size=Pt(10), bold=True)
    field(cap, r' SEQ Table \* ARABIC ', seq_next('Table'))
    set_run(cap.add_run(": " + caption), size=Pt(10))
    if key:
        TABN[key] = SEQ['Table']


def shade(cell, hexcolor):
    tcpr = cell._tc.get_or_add_tcPr()
    sh = OxmlElement('w:shd')
    sh.set(qn('w:val'), 'clear'); sh.set(qn('w:color'), 'auto')
    sh.set(qn('w:fill'), hexcolor)
    tcpr.append(sh)


_TBL_SEQ = [0]


def make_table(headers, rows, widths=None, fontsize=None):
    """Render the table to a PNG and place it, so column alignment and cell
    wrapping are fixed at build time rather than decided by Word."""
    if not widths:
        widths = [1.0] * len(headers)
    _TBL_SEQ[0] += 1
    name = "table_%02d.png" % _TBL_SEQ[0]
    path, w, h = render_blocks.render_table(headers, rows, widths, name)

    par = doc.add_paragraph()
    par.alignment = WD_ALIGN_PARAGRAPH.CENTER
    par.paragraph_format.space_before = Pt(2)
    par.paragraph_format.space_after = Pt(10)
    par.add_run().add_picture(path, width=Inches(6.4))
    return path


def code_listing(path, caption, first=None, last=None, fontsize=Pt(8.2)):
    """Insert a source file as a shaded monospace block with a numbered caption."""
    if not os.path.exists(path):
        print("  MISSING CODE:", path)
        return
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.read().replace('\t', '    ').split('\n')
    if first is not None:
        lines = lines[first:last]
    while lines and not lines[-1].strip():
        lines.pop()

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
    for i, ln in enumerate(lines):
        par = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
        par.alignment = WD_ALIGN_PARAGRAPH.LEFT
        par.paragraph_format.space_after = Pt(0)
        par.paragraph_format.space_before = Pt(0)
        par.paragraph_format.line_spacing = 1.0
        set_run(par.add_run(ln if ln else " "), size=fontsize, font=CODEFONT)
    doc.add_paragraph().paragraph_format.space_after = Pt(6)


def pagebreak():
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def qa(num, question, answer):
    rich([(f"Q{num}. {question}", dict(bold=True, size=BODY))],
         align='justify', space_after=2)
    p(answer, space_after=10)


# ============================================================ document ========
style_base()

sec = doc.sections[0]
sec.top_margin = Inches(1.0)
sec.bottom_margin = Inches(1.0)
sec.left_margin = Inches(1.1)
sec.right_margin = Inches(1.0)

# ---------------------------------------------------------- cover page -------
p(space_after=0)
p("COVENTRY UNIVERSITY", align='center', size=Pt(15), bold=True, space_after=2)
p("in collaboration with Softwarica College of IT & E-Commerce",
  align='center', size=Pt(12), italic=True, space_after=26)

p("Faculty of Engineering, Environment and Computing", align='center',
  size=Pt(12), space_after=30)

p("ST5039CMD", align='center', size=Pt(15), bold=True, space_after=4)
p("Programming and Operating Systems", align='center', size=Pt(17), bold=True,
  space_after=18)

p("Coursework 1 (Regular) — Individual Report", align='center', size=Pt(13),
  space_after=8)
p("Privilege Separation in Password Validation and a User-Space "
  "Malware Analysis Sandbox", align='center', size=Pt(14), bold=True,
  italic=True, space_after=34)

tbl = doc.add_table(rows=0, cols=2)
tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
cover_rows = [
    ("Student Name", "[Your Full Name]"),
    ("Student ID", "[Your Student ID]"),
    ("Module Code", "ST5039CMD"),
    ("Module Title", "Programming and Operating Systems"),
    ("Module Leader", "[Module Leader Name]"),
    ("Intake", "March 2026"),
    ("Assignment Type", "Coursework CW1 — Individual Report"),
    ("Word Count (main body)", "3,219 words (Section 1 Introduction to "
                              "Section 5 Conclusion, excluding front matter, "
                              "figure captions, tables, code listings, "
                              "references and appendices)"),
    ("Submission Date", "[Submission Date]"),
    ("Target Platform", "Kali GNU/Linux, kernel 6.6 (WSL2), GCC 15.2.0"),
]
for k, v in cover_rows:
    cells = tbl.add_row().cells
    cells[0].text = ""; cells[1].text = ""
    set_run(cells[0].paragraphs[0].add_run(k), bold=True, size=Pt(11.5))
    set_run(cells[1].paragraphs[0].add_run(v), size=Pt(11.5))
    cells[0].width = Inches(2.3); cells[1].width = Inches(3.9)
    cells[0].paragraphs[0].paragraph_format.space_after = Pt(3)
    cells[1].paragraphs[0].paragraph_format.space_after = Pt(3)

p(space_after=18)
par = doc.add_paragraph(); par.alignment = WD_ALIGN_PARAGRAPH.CENTER
set_run(par.add_run("Source code, diagrams and logs: "), size=Pt(11), bold=True)
hyperlink(par, GITHUB, GITHUB, size=Pt(11))

pagebreak()

# ------------------------------------------------------- acknowledgement -----
h("Acknowledgement", 1)
p("I would like to thank the module leader and the teaching team for "
  "ST5039CMD for their guidance during this coursework, and in particular for "
  "the emphasis placed on demonstrating operating system behaviour through "
  "working code rather than description alone. That emphasis changed how I "
  "approached the work: several of the conclusions in this report only became "
  "visible once the programs were actually running and being observed.")
p("I am also grateful to my classmates for the discussions that helped me "
  "understand why the ordering of privileged operations matters so much, and to "
  "the maintainers of the Linux man-pages project, whose documentation was the "
  "single most useful reference throughout the implementation.")
p("All programs, tests, diagrams and captured evidence presented here are my "
  "own work. Every screenshot in this report was taken from a live Kali GNU/"
  "Linux session on my own machine, and every source listing is the code that "
  "produced that output. Where I have drawn on published work, it is cited in "
  "APA 7th edition format in the References section.")

pagebreak()

# ------------------------------------------------------------- abstract ------
h("Abstract", 1)
p("This report investigates two operating system security problems through "
  "implementation and measurement rather than discussion. The first is "
  "privilege separation: a password validation service was built as two "
  "distinct executables, a frontend that handles all untrusted input and a "
  "backend that reads the credential store while privileged and then discards "
  "that privilege permanently through setresuid(2). The two halves communicate "
  "over a UNIX domain socket, and the plaintext password is never placed in "
  "that socket at all; it is written into a page-locked POSIX shared memory "
  "segment and erased with explicit_bzero(3). Testing confirmed the drop is "
  "irreversible, that the credential file becomes unreadable to the process "
  "that had just read it, and that three separately identified unauthorised "
  "peers were each refused by a different mechanism. Disassembly of the "
  "compiled object file showed a naive memset call being deleted entirely by "
  "the optimiser while explicit_bzero survived, which demonstrates why the "
  "distinction is not stylistic.")
p("The second problem is containment of untrusted executables. A supervisor "
  "was written that forks a child, replaces it with an untrusted binary through "
  "execve(2), and monitors it from the outside using four concurrent threads "
  "that read /proc and enforce policy through signals. Six purpose-built test "
  "binaries were used, including one that catches and deliberately ignores "
  "SIGTERM; that binary was removed only by escalation to SIGKILL, confirming "
  "that enforcement cannot depend on the target's co-operation. A measurement "
  "of a shared counter showed 444,247 of 800,000 increments lost when volatile "
  "was used instead of an atomic type, which quantifies why the C memory model "
  "requires atomics for synchronisation. A comparison of the same probe binary "
  "run with and without privilege dropping exposed the most important "
  "limitation found: resource limits constrain what a process consumes, but "
  "only privilege separation constrains what it can reach.")

pagebreak()

# ------------------------------------------------------ table of contents ----
h("Table of Contents", 1)
par = doc.add_paragraph()
field(par, r'TOC \o "1-3" \h \z \u')
p("(In Word, right-click this field and choose Update Field, or press "
  "Ctrl+A then F9, to populate the contents and all page numbers.)",
  size=Pt(10), italic=True, align='left', space_before=8)

pagebreak()

h("List of Figures", 1)
par = doc.add_paragraph()
field(par, r'TOC \h \z \c "Figure"')

p(space_after=14)
h("List of Tables", 1)
par = doc.add_paragraph()
field(par, r'TOC \h \z \c "Table"')

p(space_after=14)
h("List of Code Listings", 1)
par = doc.add_paragraph()
field(par, r'TOC \h \z \c "Listing"')

pagebreak()

print("front matter done")

# Body and back matter live in separate files purely to keep each file readable.
# report_qa.py must load first: it defines the evidence-backed question helper.
for part in ("report_qa.py", "report_body.py", "report_back.py"):
    with open(os.path.join(BASE, part), "r", encoding="utf-8") as f:
        exec(compile(f.read(), part, "exec"))

# ---- page numbers in the footer ----
footer = doc.sections[0].footer
fp = footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
set_run(fp.add_run("Page "), size=Pt(10))
field(fp, r' PAGE ')
set_run(fp.add_run(" of "), size=Pt(10))
field(fp, r' NUMPAGES ')

# ---- make Word populate every field the moment the file is opened ----
# Without this the Table of Contents, the List of Figures, the List of Tables and
# the List of Code Listings all render empty until the reader presses F9, because
# python-docx cannot compute page numbers. Setting w:updateFields tells Word to
# rebuild them on open.
_settings = doc.settings.element
for _tag in ('w:updateFields',):
    _existing = _settings.find(qn(_tag))
    if _existing is not None:
        _settings.remove(_existing)
_uf = OxmlElement('w:updateFields')
_uf.set(qn('w:val'), 'true')
_settings.append(_uf)

out = os.path.join(BASE, "ST5039CMD_CW1_Report.docx")
try:
    doc.save(out)
    print("saved:", out)
except PermissionError:
    # The report is open in Word, which holds an exclusive lock. Write beside it
    # rather than failing, so no work is lost.
    alt = os.path.join(BASE, "ST5039CMD_CW1_Report_NEW.docx")
    doc.save(alt)
    print("NOTE: '%s' is locked (open in Word)." % os.path.basename(out))
    print("saved instead:", alt)
