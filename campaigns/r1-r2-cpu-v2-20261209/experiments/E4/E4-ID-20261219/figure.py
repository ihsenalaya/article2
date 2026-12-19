"""One E4-ID drawing, emitted as accessible SVG and a 180 mm vector PDF."""
import hashlib
from html import escape
from io import BytesIO
from pathlib import Path

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

WIDTH, HEIGHT = 1400, 1315
LEFT, RIGHT = 42, WIDTH-42
INK, MUTED, GRID = "#162d42", "#41586a", "#c5d4de"
BLUE, PAPER, OCHRE = "#174f79", "#ffffff", "#ad420b"
LIGHT, STRIPE = "#e3f0f7", "#f4f7f9"
TITLE = "Identity changes across 80 observation pairs"
DESCRIPTION = ("The cross-worker group is descriptive after a failed pilot. Twenty pairs per condition compare Pod recreation on the same worker, a container "
               "restart, an added ephemeral container and Pod recreation on the other worker. "
               "Panel A shows expected states and counts of stable, changed and missing identities. "
               "Panel B counts signed and linked report pairs. Linking requires matching Pod identity, "
               "policy generation and signed hashes. The final rows independently check whether each "
               "observed leaf occurs in the policy's applied cgroup list and whether each report names "
               "that leaf in its single cgroup field. Strips run from repetition 1 to 20.")

# Booleans indicate a change, in the order of the five identity fields below.
IDENTITIES = (("uid_changed", "Pod UID"), ("node_changed", "Worker node"),
              ("container_changed", "Container ID"), ("cgroup_changed", "cgroup leaf"),
              ("policy_changed", "Policy object UID"))
REPORTS = (("signed_pair", "Both signed"), ("linked_pair", "Both linked"),
           ("both_applied_leaf", "Leaf in both lists"),
           ("both_reports_select_leaf", "Leaf in both reports"))
FIELD_TITLES = dict(IDENTITIES + REPORTS)
FIELD_TITLES.update(signed_pair="Both reports signed", linked_pair="Both reports linked",
                    both_applied_leaf="Each policy list includes its observed cgroup leaf",
                    both_reports_select_leaf="Each report names its observed cgroup leaf")
CONDITIONS = {
    "same": ("Recreate on A", "Same name on A", (True, False, True, True, True)),
    "restart": ("Restart", "Same Pod on A", (False, False, True, True, False)),
    "extra": ("Ephemeral", "Same Pod on A", (False, False, True, True, False)),
    "move": ("Recreate on B", "Same name, A to B", (True, True, True, True, True)),
}
REPETITIONS = range(1, 21)
COLUMNS = (321, 586, 851, 1116)


def register_fonts():
    fonts = Path(reportlab.__file__).parent / "fonts"
    for label, filename in (("E4-ID", "Vera.ttf"), ("E4-ID-bold", "VeraBd.ttf")):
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
        self.page.setCreator("RuntimeGuard E4-ID")
        self.page.setAuthor("RuntimeGuard")
        self.page.scale(scale, scale)
        self.rect(0, 0, WIDTH, HEIGHT, PAPER)

    def rect(self, x, y, w, h, color):
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')
        self.page.setFillColor(HexColor(color))
        self.page.rect(x, HEIGHT-y-h, w, h, stroke=0, fill=1)

    def text(self, x, y, value, size=21, color=INK, bold=False, anchor="start"):
        font = "E4-ID-bold" if bold else "E4-ID"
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


def _index(rows):
    indexed = {}
    for row in rows:
        kind, rep = row.get("kind"), row.get("rep")
        if kind not in CONDITIONS or type(rep) is not int or rep not in REPETITIONS:
            raise ValueError(f"Unknown condition or repetition: {kind}, {rep}")
        if (kind, rep) in indexed:
            raise ValueError(f"Duplicate observation pair: {kind}, {rep}")
        for key, _ in IDENTITIES + REPORTS:
            if key not in row or not (row[key] is None or type(row[key]) is bool):
                raise ValueError(f"Expected a boolean or None for {key} at {kind}, {rep}")
        indexed[kind, rep] = row
    if len(indexed) != len(CONDITIONS)*len(REPETITIONS):
        raise ValueError("Expected 20 pairs in each of four conditions")
    return indexed


def _tile(d, x, y, state, width, height):
    # The ink, outlined and slashed marks remain distinct in monochrome.
    if state is True:
        d.rect(x, y, width, height, BLUE)
    elif state is False:
        d.rect(x, y, width, height, MUTED)
        d.rect(x+1.6, y+1.6, width-3.2, height-3.2, LIGHT)
    else:
        d.rect(x, y, width, height, OCHRE)
        d.line(x+1.2, y+height-2, x+width-1.2, y+2, PAPER, 2)


def _panel(d, y, letter, title, labels):
    d.rect(LEFT, y-28, 36, 36, INK)
    d.text(LEFT+18, y-2, letter, 23, PAPER, True, "middle")
    d.text(LEFT+52, y, title, 28, INK, True)
    for x, (state, label) in zip((704, 919, 1161), labels):
        _tile(d, x, y-19, state, 21, 21)
        d.text(x+32, y, label, 22, INK, True)


def _cell(d, x, y, kind, key, values, expected=None):
    if expected is not None:
        states, offsets = (False, True, None), (134, 181, 226)
        labels = ("stable", "changed", "missing")
        target = "Changed" if expected else "Stable"
        d.text(x, y, target, 21, MUTED)
    else:
        states, offsets = (True, False, None), (24, 105, 195)
        labels = ("yes", "no", "missing")
        target = None
    counts = [sum(v is state for v in values) for state in states]
    summary = ", ".join(f"{n} {label}" for n, label in zip(counts, labels))
    description = f"{CONDITIONS[kind][0]}, {FIELD_TITLES[key]}. "
    if target:
        description += f"Expected {target.lower()}. "
    description += summary + "."
    d.svg.append(f'<g id="{kind}-{key}" role="group" aria-label="{escape(description)}">')
    for offset, count, state in zip(offsets, counts, states):
        color = OCHRE if state is None and count else INK
        d.text(x+offset, y, str(count), 23, color, bool(count), "middle")
    for pos, value in enumerate(values):
        _tile(d, x+12*pos, y+13, value, 9.5, 14)
    d.svg.append("</g>")


def _drawing(indexed):
    d = Drawing()
    d.text(LEFT, 53, TITLE, 37, INK, True)
    d.text(RIGHT, 52, "E4-ID", 23, MUTED, True, "end")
    d.text(LEFT, 93, "Each condition has 20 pairs. Each strip shows repetitions 1 to 20 from left to right.", 23, MUTED)
    d.line(LEFT, 115, RIGHT, 115, INK, 2)

    _panel(d, 164, "A", "Identity by condition",
           ((False, "S   Stable"), (True, "C   Changed"), (None, "?   Missing")))
    d.text(LEFT, 264, "Identifier", 21, MUTED, True)
    for x, (title, subtitle, _) in zip(COLUMNS, CONDITIONS.values()):
        d.text(x+119, 211, title, 24, INK, True, "middle")
        d.text(x+119, 237, subtitle, 20, MUTED, False, "middle")
        d.text(x, 270, "Expected", 20, MUTED, True)
        for offset, label in ((134, "S"), (181, "C"), (226, "?")):
            d.text(x+offset, 270, label, 20, MUTED, True, "middle")
    d.line(LEFT, 283, RIGHT, 283)
    for i, (key, name) in enumerate(IDENTITIES):
        y = 316+76*i
        if i % 2:
            d.rect(LEFT, y-27, RIGHT-LEFT, 73, STRIPE)
        d.text(LEFT+4, y+10, name, 23, INK, True)
        for x, (kind, (_, _, expected)) in zip(COLUMNS, CONDITIONS.items()):
            values = [indexed[kind, rep][key] for rep in REPETITIONS]
            _cell(d, x, y, kind, key, values, expected[i])
    d.line(LEFT, 665, RIGHT, 665)
    d.text(LEFT, 696, "A and B are workers. The cgroup identity includes the worker boot ID. The policy UID identifies the policy object.",
           21, MUTED)
    d.text(LEFT, 726, "The restart compares successive workload containers. The ephemeral case compares the original and added containers.",
           21, MUTED)

    _panel(d, 786, "B", "Paired reports and policies",
           ((True, "Yes"), (False, "No"), (None, "Missing")))
    d.text(LEFT, 862, "Pair property", 21, MUTED, True)
    for x, (title, _, _) in zip(COLUMNS, CONDITIONS.values()):
        d.text(x+119, 831, title, 24, INK, True, "middle")
        for offset, label in ((24, "Yes"), (105, "No"), (195, "Missing")):
            d.text(x+offset, 862, label, 20, MUTED, True, "middle")
    d.line(LEFT, 875, RIGHT, 875)
    for i, (key, name) in enumerate(REPORTS):
        y = 908+76*i
        if i % 2:
            d.rect(LEFT, y-27, RIGHT-LEFT, 73, STRIPE)
        d.text(LEFT+4, y+10, name, 22, INK, True)
        for x, kind in zip(COLUMNS, CONDITIONS):
            values = [indexed[kind, rep][key] for rep in REPETITIONS]
            _cell(d, x, y, kind, key, values)
    d.line(LEFT, 1180, RIGHT, 1180)
    d.text(LEFT, 1216, "Linking requires both reports to match the Pod identity, policy generation and signed hashes for each observation.",
           21, MUTED)
    d.text(LEFT, 1249, "The last two rows independently check each leaf against the policy’s applied list and the report’s single cgroup field.",
           21, MUTED)
    d.text(LEFT, 1282, "The A to B group is descriptive only. Its pilot failed the policy linkage check.", 21, INK, True)
    return d.finish()


def render(rows, dest):
    """Write summary.svg and summary.pdf from 80 pairs, with explicit None for missing observations.

    The caller supplies both_applied_leaf and both_reports_select_leaf independently.
    Each refers to the observed leaf for each member of the pair, which can differ.
    """
    svg, pdf = _drawing(_index(rows))
    dest = Path(dest)
    (dest / "summary.svg").write_bytes(svg)
    (dest / "summary.pdf").write_bytes(pdf)
