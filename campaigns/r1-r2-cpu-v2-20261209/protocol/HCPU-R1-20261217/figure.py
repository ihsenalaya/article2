"""Render the local software controls. No GPU conclusions."""
from pathlib import Path
import json,csv,sys
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.colors import HexColor
from xml.sax.saxutils import escape
from collections import Counter
def render(data,output):
    summary=json.loads((data/'summary.json').read_bytes())
    if summary['hardware_qualified'] or summary['scope']!='kind-only':raise ValueError('wrong scope')
    with (data/'variants.csv').open() as f:raw=list(csv.DictReader(f))
    totals,observed=Counter(),Counter()
    for r in raw:
        totals[r['family']]+=int(r['planned'])
        observed[r['family']]+=int(r['observed_qualified'])
    pdf=Canvas(str(output/'coverage.pdf'),pagesize=(640,361),invariant=True)
    pdf.setTitle('RuntimeGuard | kind software control coverage')
    svg=['<svg xmlns="http://www.w3.org/2000/svg" width="640" height="361" viewBox="0 0 640 361">']
    def text(x,y,label,n=12,bold=False,color='#172f45'):
        pdf.setFillColor(HexColor(color))
        pdf.setFont('Helvetica-Bold' if bold else 'Helvetica',n)
        pdf.drawString(x,361-y,label)
        svg.append(f'<text x="{x}" y="{y}" font-family="Helvetica,Arial,sans-serif" font-weight="{700 if bold else 400}" font-size="{n}" fill="{color}">{escape(label)}</text>')
    def rect(x,y,w,h,color):
        pdf.setFillColor(HexColor(color))
        pdf.rect(x,361-y-h,w,h,stroke=0,fill=1)
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{color}"/>')
    rect(0,0,640,361,'#ffffff')
    text(24,30,'RuntimeGuard   /   Software controls on kind',18,True)
    text(24,51,'Counts of local trials with the specified outcome, by family. Each variant has 10 replicates.',11)
    for i,(family,n) in enumerate(totals.items()):
        y=82+i*31
        text(24,y,family.capitalize())
        rect(134,y-10,359,10,'#edf2f5')
        rect(134,y-10,359*observed[family]/max(totals.values()),10,'#087976')
        text(516,y,str(observed[family])+' / '+str(n),12,True)
    rect(24,295,590,1,'#bdccd6')
    text(24,317,'Hardware-qualified trials     0',13,True,'#963e16')
    text(24,339,'No GPU inference, device assignment, confidential-computing attestation or vTPM measurement.',11)
    pdf.save()
    (output/'coverage.svg').write_bytes(('\n'.join(svg+['</svg>'])+'\n').encode())
if __name__=='__main__':render(*map(Path,sys.argv[1:]))
