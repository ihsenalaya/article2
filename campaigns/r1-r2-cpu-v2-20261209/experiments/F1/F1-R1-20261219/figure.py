"""One F1 drawing, emitted as accessible SVG and a 180 mm vector PDF."""
import hashlib
from html import escape
from io import BytesIO
from math import ceil, floor, isfinite, log10
from pathlib import Path

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from f1_analysis import COMPONENTS, LABELS

WIDTH, HEIGHT = 1400, 1020
LEFT, RIGHT = 42, WIDTH-42
INK, MUTED, GRID = "#162d42", "#41586a", "#c5d4de"
BLUE, TEAL, PAPER = "#225f9e", "#006e61", "#ffffff"
TITLE = "Audit-mode CPU cost per attempted execution"
DESCRIPTION = ("Paired CPU differences across 30 blocks. Circles show the original generator, diamonds "
               "show inherited streams and the square shows the difference in total overhead. "
               "Horizontal lines give 95% bootstrap intervals.")


def register_fonts():
    fonts = Path(reportlab.__file__).parent / "fonts"
    for label, filename in (("F1", "Vera.ttf"), ("F1-bold", "VeraBd.ttf")):
        pdfmetrics.registerFont(TTFont(label, str(fonts/filename)))


class Drawing:
    def __init__(self):
        register_fonts()
        self.svg = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
            f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title description">',
            '<title id="title">'+TITLE+'</title>',
            '<desc id="description">'+DESCRIPTION+'</desc>',
            '<g font-family="Bitstream Vera Sans, DejaVu Sans, Arial, sans-serif">'
        ]
        scale = 180 * mm / WIDTH
        self.pdf = BytesIO()
        self.page = Canvas(self.pdf, pagesize=(scale*WIDTH, scale*HEIGHT), invariant=1, pageCompression=1)
        self.page.setTitle(TITLE)
        self.page.setCreator("RuntimeGuard F1")
        self.page.setAuthor("RuntimeGuard")
        self.page.scale(scale, scale)
        self.rect(0, 0, WIDTH, HEIGHT, PAPER)

    def rect(self, x, y, w, h, color):
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')
        self.page.setFillColor(HexColor(color))
        self.page.rect(x, HEIGHT-y-h, w, h, stroke=0, fill=1)

    def text(self, x, y, value, size=21, color=INK, bold=False, anchor="start"):
        font = "F1-bold" if bold else "F1"
        weight = 700 if bold else 400
        width = pdfmetrics.stringWidth(value, font, size)
        start = x - width*{"start":0, "end":1, "middle":0.5}[anchor]
        if start < 0 or start+width > WIDTH or size < 20:
            raise ValueError(f"Outside print bounds: {value}")
        self.svg.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" '
                        f'font-weight="{weight}" text-anchor="{anchor}">{escape(value)}</text>')
        self.page.setFillColor(HexColor(color))
        self.page.setFont(font, size)
        self.page.drawString(start, HEIGHT-y, value)

    def line(self, x1, y1, x2, y2, color=GRID, width=1.5):
        self.svg.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                        f'stroke="{color}" stroke-width="{width}"/>')
        self.page.setStrokeColor(HexColor(color))
        self.page.setLineWidth(width)
        self.page.line(x1, HEIGHT-y1, x2, HEIGHT-y2)

    def marker(self, x, y, variant, color):
        self.page.setFillColor(HexColor(color))
        if variant == "original":
            self.svg.append(f'<circle cx="{x}" cy="{y}" r="8" fill="{color}"/>')
            self.page.circle(x, HEIGHT-y, 8, fill=1, stroke=0)
        elif variant == "inherited":
            points = [(x, y-10), (x+10, y), (x, y+10), (x-10, y)]
            data = " ".join(f"{a},{b}" for a, b in points)
            self.svg.append(f'<polygon points="{data}" fill="{PAPER}" stroke="{color}" stroke-width="3"/>')
            self.page.setFillColor(HexColor(PAPER))
            self.page.setStrokeColor(HexColor(color))
            self.page.setLineWidth(3)
            path = self.page.beginPath()
            path.moveTo(x, HEIGHT-y+10)
            for a, b in points[1:]:
                path.lineTo(a, HEIGHT-b)
            path.close()
            self.page.drawPath(path, fill=1, stroke=1)
        else:
            self.rect(x-8, y-8, 16, 16, color)

    def finish(self):
        raw = ("\n".join(self.svg) + "\n</g>\n</svg>\n").encode("utf-8")
        self.page.setSubject(DESCRIPTION + " Source SVG SHA256 " + hashlib.sha256(raw).hexdigest())
        self.page.showPage()
        self.page.save()
        return raw, self.pdf.getvalue()


def ticks_for(values):
    low, high = min(0, min(values)), max(0, max(values))
    if low == high:
        return [-1, -0.5, 0, 0.5, 1]
    rough = (high-low)/5
    order = 10 ** floor(log10(rough))
    step = next(m*order for m in (1, 2, 2.5, 5, 10) if m*order >= rough)
    return [step*i for i in range(floor(low/step), ceil(high/step)+1)]


def label(value):
    if abs(value) >= 10000 or 0 < abs(value) < .01:
        return f"{value:.2g}".replace("-", "−")
    return f"{value:.2f}".replace("-", "−")


def render(estimates):
    """Return UTF-8 SVG and binary PDF for the nine paired CPU estimates."""
    data = {}
    for row in estimates:
        key = row["contrast"], row["variant"]
        point = tuple(row["cpu_"+k+"_us"] for k in ("mean", "low95", "high95"))
        if (key in data or row["n_blocks"] != 30 or not all(isfinite(x) for x in point)
                or point[2] < point[1]):
            raise ValueError("Invalid F1 estimate")
        data[key] = point
    order = [(name, var) for name, _, _ in COMPONENTS for var in ("original", "inherited")]
    order.append(("generator_effect", "original_minus_inherited"))
    if data.keys() != set(order):
        raise ValueError("Expected both variants, three stages, totals and stream effect")
    ticks = ticks_for([t for triple in data.values() for t in triple])

    def x(v):
        return round(430 + (v-ticks[0])*495/(ticks[-1]-ticks[0]), 4)

    d = Drawing()
    d.text(LEFT, 50, TITLE, 35, INK, True)
    d.text(RIGHT, 48, "R2.13 · F1", 23, BLUE, True, "end")
    d.text(LEFT, 89, "30 paired blocks   ·   2,000 attempts per trial   ·   10,000 whole-block bootstrap samples",
           23, MUTED)
    d.line(LEFT, 113, RIGHT, 113, INK, 2)
    d.text(LEFT, 164, "Component", 22, MUTED, True)
    d.text(263, 164, "Streams", 22, MUTED, True)
    d.text(678, 155, "CPU difference (µs per attempt)", 23, INK, True, "middle")
    d.text(1061, 164, "Mean", 22, MUTED, True, "end")
    d.text(RIGHT, 164, "95% interval", 22, MUTED, True, "end")
    top, step = 214, 67
    bottom = top + 9*step
    d.rect(LEFT-10, top+6*step, RIGHT-LEFT+20, 2*step, "#edf4f8")
    for tick in ticks:
        d.line(x(tick), top, x(tick), bottom, "#526b7a" if tick == 0 else "#d2dee6",
               2.5 if tick == 0 else 1.4)
        d.text(x(tick), top-17, f"{tick:.5g}".replace("-", "−"), 20, MUTED, anchor="middle")
    for i, (name, variant) in enumerate(order):
        y = top + i*step
        cy = y+33
        avg, lo, hi = data[name, variant]
        if i%2 == 0:
            d.line(LEFT, y, RIGHT, y)
        if i == 8:
            color = INK
            d.text(LEFT, cy-4, LABELS[name], 22, INK, True)
            d.text(LEFT, cy+21, "Original total − inherited total", 20, MUTED)
        else:
            if i%2 == 0:
                _, high, low = COMPONENTS[i//2]
                d.text(LEFT, y+61, LABELS[name], 22, INK, True)
                d.text(LEFT, y+91, high+" − "+low, 21, MUTED)
            color = BLUE if variant == "original" else TEAL
            d.text(263, cy+8, variant.title(), 22, color, True)
        d.svg.append(f'<g id="{name}-{variant}"><title>{name}, {variant}, mean {avg} µs, '
                     f'95% interval [{lo}, {hi}] µs</title>')
        d.line(x(lo), cy, x(hi), cy, color, 3.5)
        for value in (lo, hi):
            d.line(x(value), cy-8, x(value), cy+8, color, 2.5)
        d.marker(x(avg), cy, variant, color)
        d.text(1061, cy+8, label(avg), 23, color, True, "end")
        d.text(RIGHT, cy+8, f"[{label(lo)}, {label(hi)}]", 22, INK, anchor="end")
        d.svg.append("</g>")
    d.line(LEFT, bottom, RIGHT, bottom, INK, 2)
    d.text(LEFT, 858, "Markers show means across 30 blocks. Bars show pointwise 95% bootstrap intervals.", 22, INK)
    d.text(LEFT, 896, "Original leaves child streams unspecified. Inherited passes the parent’s three standard streams.",
           22, MUTED)
    d.text(LEFT, 934, "CPU time covers the generator and its reaped children. Each difference uses the same block.",
           22, MUTED)
    d.text(LEFT, 972, "A positive stream effect means lower total CPU overhead with inherited streams.", 22, MUTED)
    return d.finish()
