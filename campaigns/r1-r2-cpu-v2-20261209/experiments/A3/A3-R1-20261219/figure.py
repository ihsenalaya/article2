"""One A3 drawing, emitted as accessible SVG and a 180 mm vector PDF."""
import hashlib
from html import escape
from io import BytesIO
from math import ceil, floor, log10
from pathlib import Path

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

WIDTH, HEIGHT = 1400, 1112
LEFT, RIGHT = 42, WIDTH-42
INK, MUTED, GRID = "#162d42", "#41586a", "#c5d4de"
BLUE, TEAL, PAPER = "#225f9e", "#006e61", "#ffffff"
LIGHT, STRIPE = "#9ddcd0", "#f0f5f8"
TITLE = "Time from policy readiness to release"
DESCRIPTION = ("Per-Pod total and residual margins by concurrency. Stacked bars split the summed "
               "time of paired margins into pre-check and residual time. Stage intervals "
               "bound the median time after readiness before cgroup creation, from cgroup creation "
               "to launcher exec and from exec to first check.")


def register_fonts():
    fonts = Path(reportlab.__file__).parent / "fonts"
    for label, filename in (("A3", "Vera.ttf"), ("A3-bold", "VeraBd.ttf")):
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
        self.page.setCreator("RuntimeGuard A3")
        self.page.setAuthor("RuntimeGuard")
        self.page.scale(scale, scale)
        self.rect(0, 0, WIDTH, HEIGHT, PAPER)

    def rect(self, x, y, w, h, color):
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')
        self.page.setFillColor(HexColor(color))
        self.page.rect(x, HEIGHT-y-h, w, h, stroke=0, fill=1)

    def text(self, x, y, value, size=21, color=INK, bold=False, anchor="start"):
        font = "A3-bold" if bold else "A3"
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

    def finish(self):
        raw = ("\n".join(self.svg) + "\n</g>\n</svg>\n").encode("utf-8")
        self.page.setSubject(DESCRIPTION + " Source SVG SHA256 " + hashlib.sha256(raw).hexdigest())
        self.page.showPage()
        self.page.save()
        return raw, self.pdf.getvalue()


def _ms(value):
    if value is None:
        return "—"
    if 0 < value < .01 or value >= 1e5:
        return f"{value:.2g}"
    return f"{value:.2f}"


def _interval(low, high):
    if low == high:
        return _ms(low)
    # Round outwards in displayed bounds, including intervals narrower than 0.01 ms.
    from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR
    unit = Decimal("1") if high >= 1e6 else Decimal("0.01")
    a = Decimal(str(low)).quantize(unit, rounding=ROUND_FLOOR)
    b = Decimal(str(high)).quantize(unit, rounding=ROUND_CEILING)
    return f"[{a}, {b}]"


def _scale(value):
    if not value:
        return 0
    base = 10 ** floor(log10(value))
    return ceil(value / base) * base


def render(levels, long):
    """Emit the complete cohort and the strict >1 s subset on the same page."""
    d = Drawing()

    def heading(y, letter, title):
        d.rect(LEFT, y-28, 36, 36, INK)
        d.text(LEFT+18, y-2, letter, 23, PAPER, True, "middle")
        d.text(LEFT+52, y, title, 27, INK, True)

    def number(x, y, label, strong=False):
        d.text(x, y, str(label), 22, INK, strong, "end")

    def labels(y, end_labels):
        for x, label in end_labels:
            d.text(x, y, label, 20, MUTED, True, "end")
        d.line(LEFT, y+12, RIGHT, y+12)

    d.text(LEFT, 53, TITLE, 37, INK, True)
    d.text(LEFT, 92, "Cooperative launcher   ·   audit mode   ·   100 ms polling   ·   five series per level   ·   durations in ms",
           23, MUTED)
    d.line(LEFT, 114, RIGHT, 114, INK, 2)
    heading(159, "A", "Release margins at each concurrency level")
    for x1, x2, label, color in [(156, 583, "Total margin", INK), (609, 928, "Pre-check delay", BLUE),
                                  (954, RIGHT, "Residual delay", TEAL)]:
        d.text((x1+x2)/2, 203, label, 23, color, True, "middle")
        d.line(x1, 216, x2, 216, color, 3)
    labels(248, [(118, "Pods"), (292, "n / starts"), (437, "Median"), (572, "p95"),
                 (750, "n > 0"), (918, "Median > 0"), (1059, "n"), (1204, "Median"), (1345, "p95")])
    for i, g in enumerate(levels):
        y = 294+i*43
        if i % 2:
            d.rect(LEFT, y-29, RIGHT-LEFT, 40, STRIPE)
        number(118, y, g["concurrency"], True)
        number(292, y, f"{g['n_total']} / {g['n_requested']}")
        number(437, y, _ms(g["total_median_ms"]), True)
        number(572, y, _ms(g["total_p95_ms"]))
        number(750, y, g["n_pre_positive"])
        number(918, y, _ms(g["pre_positive_median_ms"]))
        number(1059, y, g["n_decomposed"])
        number(1204, y, _ms(g["residual_median_ms"]), True)
        number(1345, y, _ms(g["residual_p95_ms"]))
    d.text(LEFT, 421, "Only positive pre-check delays enter their median. The residual starts once the policy is ready and checks have begun.",
           21, MUTED)

    has_long = any(g["n_long"] for g in long)
    focus = long if has_long else levels
    title = "Paired time for margins over one second"
    if not has_long:
        title = "All margins, none over one second" if any(g["n_total"] for g in levels) else "No measurable margins"
    heading(486, "B", title)
    d.rect(928, 466, 26, 19, BLUE)
    d.text(964, 483, "Pre-check", 21, INK, True)
    d.rect(1141, 466, 26, 19, LIGHT)
    d.text(1177, 483, "Residual", 21, INK, True)
    labels(536, [(118, "Pods"), (296, "> 1 s / valid"), (413, "Paired"), (550, "Pre > 0"),
                 (1010, "Share of paired time"), (1188, "Residual %"), (1345, "Res. p95")])
    for i, g in enumerate(focus):
        y = 583+i*45
        number(118, y, g["concurrency"], True)
        number(296, y, f"{g['n_long']} / {g['n_available']}")
        number(413, y, g["n_decomposed"])
        number(550, y, g["n_pre_positive"])
        pct = g["residual_share_pct"]
        x, width = 595, 415
        if pct is not None:
            d.rect(x, y-20, width, 22, LIGHT)
            d.rect(x, y-20, width*(1-pct/100), 22, BLUE)
        else:
            d.text(x+width/2, y, "—", 22, MUTED, False, "middle")
        number(1188, y, _ms(pct), True)
        number(1345, y, _ms(g["residual_p95_ms"]))
    d.text(LEFT, 716, "Bars split summed margins for Pods with all three timestamps. Each bar spans 100% of that level’s paired time.",
           21, MUTED)

    heading(781, "C", "Pre-check stages for margins over one second" if has_long else "Pre-check stages for all margins")
    labels(829, [(118, "Pods"), (303, "Traced / paired")])
    columns = [(351, "before_creation", "Before cgroup creation"),
               (693, "creation_to_start", "Cgroup creation to exec"),
               (1035, "start_to_check", "Exec to first check")]
    for x, _, title in columns:
        d.text(x, 829, title, 20, MUTED, True)
    ceiling = _scale(max(g[f"{k}_median_hi_ms"] or 0 for g in focus for _, k, _ in columns))
    for i, g in enumerate(focus):
        y = 875+i*61
        number(118, y, g["concurrency"], True)
        number(303, y, f"{g['n_stages']} / {g['n_decomposed']}")
        for x, k, _ in columns:
            low, high = (g[f"{k}_median_{side}_ms"] for side in ("lo", "hi"))
            d.text(x, y, _interval(low, high), 22)
            if high is not None and ceiling:
                scale = 294 / ceiling
                d.rect(x, y+10, 294, 8, STRIPE)
                d.rect(x, y+10, high*scale, 8, LIGHT)
                d.rect(x, y+10, low*scale, 8, TEAL)
                if high:
                    d.line(x+scale*high, y+8, x+scale*high, y+20, INK, 2)
    scale_label = (f"Bars span 0 to {ceiling:g} ms." if ceiling else "No positive stage estimate.")
    d.text(LEFT, 1055, "Brackets bound each stage median after readiness. Only Pods with both container events enter these medians.",
           21, MUTED)
    d.text(LEFT, 1087, scale_label + " The pale extension shows timestamp uncertainty. A dash means no estimate.", 21, MUTED)
    return d.finish()
