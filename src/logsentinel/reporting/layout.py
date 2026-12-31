"""Measured A4 canvas. No XML, browser, image loader or user-provided resources."""

from io import BytesIO
from pathlib import Path
from threading import Lock
from unicodedata import normalize

import reportlab
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from logsentinel.reporting.models import PAGE_LIMIT, PDF_LIMIT, ReportError
from logsentinel.reporting.snapshots import Snapshot

NAVY, INK, SLATE = "#0B1120", "#0F172A", "#475569"
CYAN, TEAL, WHITE = "#22D3EE", "#0E7490", "#FFFFFF"
PALE = "#EFF5FA"
W, H = A4
LEFT, WIDTH = 42, W - 84
TITLES = {
    "executive": ("Executive", "Security Report", "MANAGEMENT BRIEF"),
    "technical": ("Technical", "Investigation Report", "SOC ANALYSIS"),
    "forensic": ("Digital Forensics", "Report", "PROVENANCE RECORD"),
}
# ReportLab's font registry and TrueType subsetting are process resources.
RENDER_LOCK = Lock()


def _wrap(value, width, size, font):
    raw = str(value)
    if len(raw) > 4096:
        raise ReportError("text_limit")
    glyphs = pdfmetrics.getFont(font).face.charWidths
    lines = []
    for paragraph in normalize("NFC", raw).split("\n"):
        line = ""
        for c in paragraph:
            char = c if c.isprintable() and ord(c) in glyphs else f"[U+{ord(c):04X}]"
            if pdfmetrics.stringWidth(line + char, font, size) > width:
                left, space, right = line.rpartition(" ")
                if space and left and pdfmetrics.stringWidth(right + char, font, size) <= width:
                    lines.append(left)
                    line = right
                else:
                    lines.append(line)
                    line = ""
            line += char
        lines.append(line)
    return lines


class Document:
    def __init__(self, s: Snapshot, uid: str, stamp: str):
        fonts = Path(reportlab.__file__).parent / "fonts"
        for name, file in (("LS", "Vera.ttf"), ("Bold", "VeraBd.ttf")):
            pdfmetrics.registerFont(TTFont(name, str(fonts / file)))
        self.buffer = BytesIO()
        self.c = Canvas(self.buffer, pagesize=A4, pageCompression=1)
        self.s, self.uid, self.stamp = s, uid, stamp
        self.title = TITLES[s.request.type]
        self.c.setTitle(" ".join(self.title[:2]))
        self.c.setAuthor("LogSentinel")
        self.c.setCreator("LogSentinel")
        self.c.setSubject("Confidential / " + s.request.profile)
        self.cover()
        self.page()

    def text(self, x, y, value, size=10, color=INK, font="LS"):
        self.c.setFillColor(color)
        self.c.setFont(font, size)
        self.c.drawString(x, H - y, str(value))

    def box(self, x, y, w, h, color):
        self.c.setFillColor(color)
        self.c.rect(x, H - y - h, w, h, fill=1, stroke=0)

    def footer(self, cover=False):
        color = "#BDD3E7" if cover else SLATE
        self.box(LEFT, 784, WIDTH, 1, CYAN if cover else "#CBD5E1")
        self.text(
            LEFT, 805, "CONFIDENTIAL   /   " + self.s.request.profile.upper(), 8, color, "Bold"
        )
        self.text(255, 805, self.uid, 8, color)
        self.text(521, 805, f"{self.c.getPageNumber():02}", 9, color, "Bold")

    def cover(self):
        self.box(0, 0, W, H, NAVY)
        self.box(0, 0, W, 7, CYAN)
        for n in range(6):
            self.c.setStrokeColor("#153148")
            self.c.circle(W - 12, H - 185, 65 + 24 * n)
        # Vector transcription of the local dashboard shield.
        c = self.c
        c.saveState()
        c.translate(LEFT, H - 44)
        c.scale(1, -1)
        c.setLineWidth(2.8)
        c.setStrokeColor(CYAN)
        c.setFillColor("#103144")
        p = c.beginPath()
        p.moveTo(20, 3)
        p.lineTo(37, 9)
        p.lineTo(37, 21)
        p.curveTo(37, 31, 29, 38, 20, 43)
        p.curveTo(11, 38, 3, 31, 3, 21)
        p.lineTo(3, 9)
        p.close()
        c.drawPath(p, fill=1)
        c.lines(
            [
                (3, 23, 11, 23),
                (11, 23, 15, 16),
                (15, 16, 20, 30),
                (20, 30, 25, 11),
                (25, 11, 29, 23),
                (29, 23, 37, 23),
            ]
        )
        c.restoreState()
        self.text(96, 74, "LogSentinel", 22, WHITE, "Bold")
        self.text(LEFT, 197, "09    /    " + self.title[2], 10, CYAN, "Bold")
        for i, line in enumerate(self.title[:2]):
            self.text(LEFT, 253 + i * 51, line, 39, WHITE, "Bold")
        self.text(
            LEFT,
            350,
            "SYNTHETIC DEMONSTRATION" if self.s.synthetic else "LOCAL INVESTIGATION",
            10,
            CYAN,
            "Bold",
        )
        self.box(LEFT, 387, WIDTH, 205, "#111F34")
        self.box(LEFT, 387, 4, 205, CYAN)
        for i, (label, value) in enumerate(
            (
                ("CASE", self.s.request.case_id),
                ("RUN", self.s.request.run_id),
                ("GENERATED UTC", self.stamp),
                ("ANALYSIS", self.s.run["kind"].upper() + "   /   COMPLETE"),
                ("DISCLOSURE", self.s.request.profile.upper()),
            )
        ):
            y = 422 + 35 * i
            self.text(62, y, label, 9, "#9CB9D4", "Bold")
            self.text(193, y, value, 11, WHITE)
        self.text(LEFT, 668, "Restricted circulation", 13, WHITE, "Bold")
        self.text(
            LEFT, 692, "Keep this report and its detached manifest under access control.", 10, WHITE
        )
        self.text(LEFT, 711, "Review the source records before drawing conclusions.", 10, WHITE)
        self.footer(True)

    def page(self):
        self.c.showPage()
        if self.c.getPageNumber() > PAGE_LIMIT:
            raise ReportError("page_limit")
        self.box(LEFT, 31, 5, 14, TEAL)
        self.text(55, 42, "LogSentinel   /   " + self.title[2], 9, INK, "Bold")
        self.text(398, 42, "RUN   " + self.s.request.run_id[:12], 9, SLATE)
        self.footer()
        self.y = 70

    def space(self, needed):
        if needed > 700:
            raise ReportError("row_limit")
        if self.y + needed > 770:
            self.page()

    def heading(self, title, color=INK):
        self.space(112)
        self.text(LEFT, self.y + 16, title, 15, color, "Bold")
        self.y += 31

    def note(self, value, color=SLATE):
        lines = _wrap(value, WIDTH, 10, "LS")
        self.space(len(lines) * 14 + 10)
        for line in lines:
            self.text(LEFT, self.y + 10, line, 10, color)
            self.y += 14
        self.y += 10

    def table(self, headers, widths, rows):
        widths = [WIDTH * n / 100 for n in widths]

        def head():
            self.box(LEFT, self.y, WIDTH, 23, "#18334B")
            x = LEFT
            for label, width in zip(headers, widths, strict=True):
                self.text(x + 6, self.y + 15, label, 8, WHITE, "Bold")
                x += width
            self.y += 23

        if not rows:
            self.note("No records in this section.")
            return
        for i, row in enumerate(rows):
            cells = [_wrap(v, w - 13, 8.5, "LS") for v, w in zip(row, widths, strict=True)]
            height = 11 * max(map(len, cells)) + 12
            if not i or self.y + height > 770:
                self.space(height + 23)
                head()
            self.box(LEFT, self.y, WIDTH, height, PALE if i % 2 == 0 else "#FAFCFE")
            x = LEFT
            for cell, width in zip(cells, widths, strict=True):
                for n, line in enumerate(cell):
                    self.text(x + 6, self.y + 14 + n * 11, line, 8.5)
                x += width
            self.y += height
        self.y += 16

    def chart(self):
        self.space(133)
        for x, label, field in (
            (LEFT, "Finding severity", "severity"),
            (LEFT + 264, "Review priority", "level"),
        ):
            self.text(x, self.y + 11, label, 11, TEAL, "Bold")
            for i, (band, color) in enumerate(
                (
                    ("CRITICAL", "#DC2626"),
                    ("HIGH", "#EA580C"),
                    ("MEDIUM", "#D97706"),
                    ("LOW", "#168369"),
                )
            ):
                y = self.y + 26 + i * 23
                n = self.s.levels.get(band, 0)
                total = self.s.run["assessments"]
                if field == "severity":
                    n = sum(g["n"] for g in self.s.groups if g["severity"] == band.lower())
                    total = self.s.run["findings"]
                self.text(x, y + 8, band, 8, SLATE, "Bold")
                self.box(x + 61, y, 135, 8, PALE)
                self.box(x + 61, y, 135 * n / max(1, total), 8, color)
                self.text(x + 205, y + 8, n, 9)
        self.y += 133

    def finish(self):
        self.c.save()
        pdf = self.buffer.getvalue()
        if len(pdf) > PDF_LIMIT:
            raise ReportError("pdf_limit")
        return pdf, self.c.getPageNumber() - 1
