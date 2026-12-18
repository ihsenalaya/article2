#!/usr/bin/env python3
"""Export the two figures.py SVGs to single-page vector PDFs at manuscript width."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas


SVG = "{http://www.w3.org/2000/svg}"
FIGURES = ("population", "factors")
NUM = r"(-?\d+(?:\.\d+)?)"
LINE = re.compile(rf"M{NUM} {NUM} L{NUM} {NUM}")
DIAMOND = re.compile(rf"M{NUM} {NUM}l6 6 -6 6 -6 -6Z")


def register_fonts():
    windows = Path(os.environ.get("WINDIR", "C:/Windows"))/"Fonts"
    bundled = Path(reportlab.__file__).parent/"fonts"
    for location, normal, bold in (
        (windows, "arial.ttf", "arialbd.ttf"),
        (Path("/usr/share/fonts/truetype/liberation2"), "LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"),
        (bundled, "Vera.ttf", "VeraBd.ttf"),
    ):
        if (location/normal).is_file() and (location/bold).is_file():
            pdfmetrics.registerFont(TTFont("E9", str(location/normal)))
            pdfmetrics.registerFont(TTFont("E9-bold", str(location/bold)))
            return normal, bold
    raise FileNotFoundError("Install a regular/bold pair of Arial, Liberation Sans or ReportLab Vera")


def labels(root, width):
    """Keep the original baselines and ensure neighboring tick labels stay disjoint."""
    groups = {}
    data = {}
    for el in root.iter(SVG+"text"):
        x, y = float(el.attrib["x"]), float(el.attrib["y"])
        string = el.text.replace("—", "-")
        name = "E9-bold" if el.get("font-weight") == "700" else "E9"
        original_size = float(el.attrib["font-size"])
        size = max(19.25, original_size)
        anchor = {"start": 0, "middle": .5, "end": 1}[el.attrib["text-anchor"]]
        if original_size == 16:
            anchor = .5  # center all numeric tick labels over their grid lines
        natural = pdfmetrics.stringWidth(string, name, size)
        data[el] = (string, x, y, name, size, anchor, natural)
        groups.setdefault(y, []).append(el)
    for group in groups.values():
        group.sort(key=lambda el: data[el][1])
        for i, el in enumerate(group):
            _, x, _, _, _, anchor, length = data[el]
            cap = length
            if anchor:
                cap = min(cap, (x-8)/anchor)
            if anchor < 1:
                cap = min(cap, (width-8-x)/(1-anchor))
            for other in group[max(0,i-1):i+2]:
                if el is other:
                    continue
                _, x2, _, _, _, a2, l2 = data[other][:7]
                span = (length*(1-anchor)+l2*a2 if x < x2 else length*anchor+l2*(1-a2))
                if span:
                    cap = min(cap, length*(abs(x2-x)-5)/span)
            if cap < length * .65:
                raise ValueError(f"Tick collision at {el.text!r}, adjust the SVG labels")
            data[el] += (cap,)
    return data


def convert(source):
    """Render only the SVG vocabulary emitted by figures.py, with live text and paths."""
    raw = source.read_bytes()
    root = ET.fromstring(raw)
    width, height = (int(root.attrib[k]) for k in ("width", "height"))
    if root.tag != SVG+"svg" or root.get("viewBox") != f"0 0 {width} {height}" or width != 1400:
        raise ValueError("Unexpected SVG dimensions")
    scale = 180 * mm / width
    buf = io.BytesIO()
    page = Canvas(buf, pagesize=(width*scale, height*scale), invariant=1, pageCompression=1)
    page.setTitle(root.findtext(SVG+"title"))
    page.setCreator("RuntimeGuard E9 · pdf_figures.py")
    page.setSubject(root.findtext(SVG+"desc") + " Source SVG SHA256 " + hashlib.sha256(raw).hexdigest())
    page.scale(scale, scale)
    text = labels(root, width)
    for el in root.iter():
        tag = el.tag.removeprefix(SVG)
        if tag in ("svg","title","desc","g"):
            continue
        if "transform" in el.attrib:
            raise ValueError("Unexpected SVG transform")
        if el.get("fill"):
            page.setFillColor(HexColor("#ffffff" if el.get("fill") == "white" else el.get("fill")))
        if el.get("stroke"):
            page.setStrokeColor(HexColor(el.get("stroke")))
            page.setLineWidth(float(el.attrib["stroke-width"]))
        if tag == "rect":
            x, y = (float(el.get(k, 0)) for k in ("x", "y"))
            w, h = (n if el.get(k) == "100%" else float(el.attrib[k])
                    for k,n in (("width",width),("height",height)))
            page.rect(x, height-y-h, w, h, fill=1, stroke=0)
        elif tag == "circle":
            page.circle(float(el.get("cx")), height-float(el.get("cy")), float(el.get("r")), fill=1, stroke=1)
        elif tag == "path":
            if match := LINE.fullmatch(el.get("d")):
                x, y, x2, y2 = map(float, match.groups())
                page.line(x, height-y, x2, height-y2)
            elif match := DIAMOND.fullmatch(el.get("d")):
                x, y = map(float, match.groups())
                diamond = page.beginPath()
                diamond.moveTo(x, height-y)
                diamond.lineTo(x+6, height-y-6)
                diamond.lineTo(x, height-y-12)
                diamond.lineTo(x-6, height-y-6)
                diamond.close()
                page.drawPath(diamond, stroke=0, fill=1)
            else:
                raise ValueError("Unknown chart symbol")
        elif tag == "text":
            string, x, y, font, size, anchor, length, drawn = text[el]
            t = page.beginText(x - drawn*anchor, height-y)
            t.setFont(font, size)
            t.setHorizScale(100*drawn/length)
            t.textOut(string)
            page.drawText(t)
        else:
            raise ValueError(f"Unexpected chart element {tag}")
    page.showPage()
    page.save()
    return buf.getvalue()


def export(source, output):
    fonts = register_fonts()
    pages = {output/(stem+".pdf"):convert(source/(stem+".svg")) for stem in FIGURES}
    for path, data in pages.items():
        if path.exists() and path.read_bytes() != data:
            raise FileExistsError(f"Use a new PDF directory to preserve {path}")
    output.mkdir(exist_ok=True, parents=True)
    for path, data in pages.items():
        if not path.exists():
            with path.open("xb") as stream:
                stream.write(data)
    return fonts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="directory with population.svg and factors.svg")
    parser.add_argument("output", nargs="?", type=Path, help="optional PDF directory, defaults to source")
    args = parser.parse_args()
    print("Embedded fonts", *export(args.source, args.output or args.source))
