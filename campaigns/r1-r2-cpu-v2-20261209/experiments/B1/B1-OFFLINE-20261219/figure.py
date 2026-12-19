"""Generate a vector comparison using the offline audit tables."""
from io import BytesIO
from pathlib import Path
import csv
from html import escape
from hashlib import sha256
import reportlab
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

W,H=1100,695
ink,muted,rule,shade="#102c42","#415c71","#c7d5de","#eff5f8"
teal,blue,rust="#087061","#245988","#984622"
for face,file in (("normal","Vera.ttf"),("bold","VeraBd.ttf")):
    pdfmetrics.registerFont(TTFont(face,str(Path(reportlab.__file__).parent/"fonts"/file)))


def draw(root):
    def data(name):
        return list(csv.DictReader((root/(name+".csv")).read_text(encoding="utf-8").splitlines()))
    historical,controls=data("historical_runs"),data("attribution")
    if len(historical)!=4 or len(controls)!=9:
        raise ValueError("coverage")
    text="B1   |   File-open counts across three controls"
    alt="Four historical measurements show 26 extra counts each. The new controls give eight or zero. The historical cause remains unresolved."
    svg=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img"><title>{text}</title><desc>{alt}</desc>']
    out=BytesIO()
    c=Canvas(out,pagesize=(550,H/2),invariant=True)
    c.setAuthor("RuntimeGuard"); c.setTitle(text); c.scale(.5,.5)
    def rect(x,y,w,h,fill):
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}"/>')
        c.setFillColor(HexColor(fill)); c.rect(x,H-y-h,w,h,stroke=0,fill=1)
    def label(x,y,s,size=18,color=ink,bold=False,center=False):
        face="bold" if bold else "normal"
        s=str(s)
        a="middle" if center else "start"
        svg.append(f'<text x="{x}" y="{y}" text-anchor="{a}" font-family="DejaVu Sans, Arial, sans-serif" font-size="{size}" fill="{color}" font-weight="{face}">{escape(s)}</text>')
        c.setFont(face,size);c.setFillColor(HexColor(color))
        if center:c.drawCentredString(x,H-y,s)
        else:c.drawString(x,H-y,s)
    rect(0,0,W,H,"#ffffff")
    label(32,46,text,30,ink,True)
    label(32,83,"Historical excess per 10-second run",21,rust,True)
    label(32,113,"Evidence count minus generator attempts. Four observations, one per requested rate.",18,muted)
    for i,r in enumerate(historical):
        x=32+262*i
        rect(x,134,249,90,"#fcf3ec")
        label(x+124,170,f"{int(r['excess_observed_minus_attempted']):+d}",29,rust,True,True)
        label(x+124,204,f"{int(r['rate_per_sec']):,} opens/s",18,ink,False,True)
    label(32,269,"Series C attribution controls",21,blue,True)
    label(32,298,"All three repetitions in each row gave the same counts. The two columns measure different quantities.",17,muted)
    label(43,343,"Trigger and target opens",18,ink,True)
    label(566,336,"Pod counter",19,teal,True,True)
    label(566,360,"excess over target attempts",16,muted,False,True)
    label(892,336,"Kernel trace",19,blue,True,True)
    label(892,360,"calls outside the generator",16,muted,False,True)
    rect(32,375,1035,2,rule)
    for i,k in enumerate(("A1","A2","A3")):
        rows=[r for r in controls if r["condition"]==k]
        y=378+68*i
        if i%2==0:rect(32,y,1035,68,shade)
        if len(rows)!=3:raise ValueError(k)
        label(44,y+41,k,19,ink,True)
        label(96,y+41,["Pod trigger, 0 opens","Pod trigger, 1,000 opens","Host trigger, 1,000 opens"][i],18)
        for x,key,col in ((566,"counted_off_target",teal),(892,"trace_off_target",blue)):
            n,={int(r[key]) for r in rows}
            label(x,y+43,str(n),26,col,True,True)
    rect(32,582,1035,2,rule)
    label(32,622,"The trigger explains the eight extra Pod counts in Series C.",21,ink,True)
    label(32,658,"The historical image and wrapper differed. The source of all 26 extra counts remains unresolved.",18,muted)
    svg.append("</svg>")
    c.showPage();c.save()
    return {"attribution.svg":("\n".join(svg)+"\n").encode(),"attribution.pdf":out.getvalue()}


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    folder=Path(__file__).parent/"results"
    for name,data in draw(folder).items():
        target=folder/name
        if args.write:
            with target.open("xb") as f:f.write(data)
        elif data!=target.read_bytes():
            raise ValueError(name)
        print(name,sha256(data).hexdigest())
