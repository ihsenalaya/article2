"""One D1 drawing, emitted as accessible SVG and a 180 mm vector PDF."""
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

WIDTH = 1400
BODY_TOP, ROW_HEIGHT = 281, 118
LEFT, RIGHT = 42, WIDTH-42
INK, MUTED, GRID = "#162d42", "#41586a", "#c5d4de"
BLUE, STRIPE, PAPER = "#194f77", "#f0f5f8", "#ffffff"
TITLE = "RuntimeGuard after Pod recreation"
POLICY_NOTE = "Each pair covers two Pods. Report linkage and exact container attribution are separate checks."
DESCRIPTION = ("Twenty RuntimeGuard pairs, with one calibration pair excluded. "
               "The first Pod runs on worker A and the replacement on A or B. "
               "The strips show repetitions 1 to 10 from left to right. "
               "A filled square indicates that the criterion was met. "
               "An outlined square with a dash marks an unmet criterion. "
               + POLICY_NOTE + " The authorised reads provide no evidence about refusals.")
PLACEMENTS = {"same": "Same worker (A to A)", "move": "Different worker (A to B)"}
COLUMNS = tuple(PLACEMENTS)
CENTRES = (711, 1143)
REPS = range(1, 11)
PROPERTIES = {
    "identity": ("New identities", "The replacement has a new Pod UID,", "container ID and cgroup."),
    "allowed_pair": ("Marker read", "Both authorised reads return", "the expected 34-byte marker."),
    "policy_pair": ("Policy status", "Both Pods have an active, verified policy", "for the observed generation."),
    "linked_pair": ("Report linkage", "Both signed reports link to", "their respective policies."),
    "both_report_leaf": ("Container attribution", "Each signed report names the measured", "container’s own cgroup."),
}
BODY_END = BODY_TOP + len(PROPERTIES)*ROW_HEIGHT
HEIGHT = BODY_END + 105


def register_fonts():
    fonts = Path(reportlab.__file__).parent / "fonts"
    for label, filename in (("D1", "Vera.ttf"), ("D1-bold", "VeraBd.ttf")):
        pdfmetrics.registerFont(TTFont(label, str(fonts/filename)))


class Drawing:
    def __init__(self, description):
        register_fonts()
        self.svg = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" '
            f'viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title description">',
            '<title id="title">'+TITLE+'</title>',
            '<desc id="description">'+escape(description)+'</desc>',
            '<g font-family="Bitstream Vera Sans, DejaVu Sans, Arial, sans-serif">'
        ]
        scale = 180 * mm / WIDTH
        self.pdf = BytesIO()
        self.page = Canvas(self.pdf, pagesize=(scale*WIDTH, scale*HEIGHT), invariant=1, pageCompression=1)
        self.page.setTitle(TITLE)
        self.page.setCreator("RuntimeGuard D1")
        self.page.setAuthor("RuntimeGuard")
        self.page.scale(scale, scale)
        self.rect(0, 0, WIDTH, HEIGHT, PAPER)

    def rect(self, x, y, w, h, color):
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')
        self.page.setFillColor(HexColor(color))
        self.page.rect(x, HEIGHT-y-h, w, h, stroke=0, fill=1)

    def text(self, x, y, value, size=21, color=INK, bold=False, anchor="start"):
        font = "D1-bold" if bold else "D1"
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
    table = {}
    for row in rows:
        key = placement, rep = row.get("placement"), row.get("rep")
        if (row.get("tool") != "runtimeguard" or placement not in COLUMNS
                or type(rep) is not int or rep not in REPS or key in table):
            raise ValueError(f"Unknown or duplicate observation {key}")
        if any(type(row.get(field)) is not bool for field in PROPERTIES):
            raise ValueError(f"Missing or nonboolean result at {key}")
        table[key] = row
    if len(table) != len(COLUMNS)*len(REPS):
        raise ValueError("Expected ten RuntimeGuard pairs per placement")
    return table


def _cells(table):
    for field, (title, first, second) in PROPERTIES.items():
        for placement in COLUMNS:
            values = [table[placement, rep][field] for rep in REPS]
            label = f"{PLACEMENTS[placement]}, {title}. {first} {second} Observed in {sum(values)} of 10 pairs."
            if not all(values):
                absent = ", ".join(str(i) for i, v in enumerate(values, 1) if not v)
                label += f" Absent in repetitions {absent}."
            yield (field, placement), (values, label)


def _mark(d, x, y, positive):
    d.rect(x, y, 18, 18, BLUE if positive else MUTED)
    if not positive:
        d.rect(x+2, y+2, 13, 14, PAPER)
        d.line(x+4, y+9, x+13, y+9, INK, 2)


def _cell(d, centre, top, key, values, label):
    field, placement = key
    name = f"{placement}-{field}"
    d.svg.append(f'<g id="{name}" role="group" aria-label="{escape(label)}">')
    d.text(centre, top+46, f"{sum(values)} / 10", 27, INK, True, "middle")
    for i, value in enumerate(values):
        _mark(d, centre-153+32*i, top+65, value)
    d.svg.append("</g>")


def _draw(table):
    cells = dict(_cells(table))
    d = Drawing(DESCRIPTION + " " + " ".join(label for _, label in cells.values()))
    d.text(LEFT, 53, TITLE, 37, INK, True)
    d.text(RIGHT, 52, "D1 follow-up", 25, MUTED, True, "end")
    d.text(LEFT, 93, "20 pairs on two workers. Each replacement reuses the original Pod name. One calibration pair is excluded.", 21, MUTED)
    d.line(LEFT, 117, RIGHT, 117, INK, 2)

    _mark(d, LEFT, 142, True)
    d.text(LEFT+30, 159, "Observed", 22, INK, True)
    _mark(d, 270, 142, False)
    d.text(300, 159, "Not observed", 22, INK, True)
    d.text(RIGHT, 159, "Read each strip from left to right, from repetition 1 to 10.", 22, MUTED, False, "end")

    d.text(LEFT+9, 251, "Observation", 23, MUTED, True)
    for centre, title in zip(CENTRES, PLACEMENTS.values()):
        d.text(centre, 211, title, 26, INK, True, "middle")
        d.line(centre-178, 226, centre+178, 226, BLUE, 3)
        for i in range(10):
            d.text(centre-144+32*i, 262, str(i+1), 20, MUTED, False, "middle")
    d.line(LEFT, 279, RIGHT, 279)

    for i, (field, (title, first, second)) in enumerate(PROPERTIES.items()):
        top = BODY_TOP+i*ROW_HEIGHT
        if i % 2:
            d.rect(LEFT, top, RIGHT-LEFT, ROW_HEIGHT, STRIPE)
        d.text(LEFT+9, top+34, title, 24, INK, True)
        d.text(LEFT+9, top+63, first, 21, MUTED)
        d.text(LEFT+9, top+90, second, 21, MUTED)
        for centre, placement in zip(CENTRES, COLUMNS):
            key = field, placement
            _cell(d, centre, top, key, *cells[key])
    d.line(927, 228, 927, BODY_END)
    d.line(LEFT, BODY_END+1, RIGHT, BODY_END+1)
    d.text(LEFT, BODY_END+41, POLICY_NOTE, 21, MUTED)
    d.text(LEFT, BODY_END+74, "These observations cover authorised reads. They cannot establish protection at startup.", 21, MUTED)
    return d.finish()


def render(rows, dest):
    """Write deterministic vector summary.svg and summary.pdf in an existing directory."""
    svg, pdf = _draw(_index(rows))
    dest = Path(dest)
    (dest / "summary.svg").write_bytes(svg)
    (dest / "summary.pdf").write_bytes(pdf)
