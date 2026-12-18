"""Deterministic vector drawing shared by the SVG and PDF outputs.

Coordinates are expressed in points. PDF uses the standard Helvetica fonts.
The SVG has the same layout, text and underlying mark coordinates.
"""
import math
from html import escape

NAVY="172F45"
SLATE="486074"
TEAL="007B72"
RUST="B34823"
PALE="E7EDF2"
MID="A8BDCD"
WHITE="FFFFFF"
MINT="D9F0E9"
SOFT="F5F8FA"
BLUE="225D86"

def n(value):
    return f"{value:.4f}".rstrip("0").rstrip(".") or "0"

def rgb(s):
    return " ".join(n(int(s[j:j+2],16)/255) for j in (0,2,4))

def fmt(x,places=3):
    return f"{x:,.{places}f}"

def label(x):
    return f"{x:,.0f}" if abs(x)>=100 else (f"{x:.3g}" if x else "0")

class Canvas:
    def __init__(self,width,height,title):
        self.w,self.h=width,height
        self.svg=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}pt" height="{height}pt" '
                  f'viewBox="0 0 {width} {height}" role="img"><title>{escape(title)}</title>']
        self.pdf=[]
        self.rect(0,0,width,height,WHITE)
        self.text(30,26,"RUNTIMEGUARD     /     E10     /     H100 CC",9,TEAL,True)
        self.text(30,57,title,21,NAVY,True)
    def rect(self,x,y,w,h,color):
        self.svg.append(f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}" fill="#{color}"/>')
        self.pdf.append(f"{rgb(color)} rg {n(x)} {n(self.h-y-h)} {n(w)} {n(h)} re f")
    def line(self,x,y,x2,y2,c=PALE,l=1):
        self.svg.append(f'<line x1="{n(x)}" y1="{n(y)}" x2="{n(x2)}" y2="{n(y2)}" stroke="#{c}" stroke-width="{n(l)}"/>')
        self.pdf.append(f"{rgb(c)} RG {n(l)} w {n(x)} {n(self.h-y)} m {n(x2)} {n(self.h-y2)} l S")
    def polygon(self,pts,col):
        self.svg.append('<polygon points="'+" ".join(f"{n(x)},{n(y)}" for x,y in pts)+f'" fill="#{col}"/>')
        self.pdf.append(f"{rgb(col)} rg "+" ".join(f"{n(x)} {n(self.h-y)} "+("m" if j==0 else "l")
                                                   for j,(x,y) in enumerate(pts))+" h f")
    def diamond(self,x,y,r,col):
        self.polygon([(x,y-r),(x+r,y),(x,y+r),(x-r,y)],col)
    def circle(self,x,y,r,col):
        # A regular dodecagon keeps sub-two-point marks compact in both formats.
        self.polygon([(x+r*math.cos(j*math.pi/6),y+r*math.sin(j*math.pi/6)) for j in range(12)],col)
    def text(self,x,y,t,size=10,color=NAVY,bold=False,align="start"):
        t=str(t)
        t.encode("ascii")
        self.svg.append(f'<text x="{n(x)}" y="{n(y)}" fill="#{color}" text-anchor="{align}" '
                        f'font-size="{n(size)}" font-family="Helvetica,Arial,sans-serif" '
                        f'font-weight="{700 if bold else 400}">{escape(t)}</text>')
        if align!="start":
            width=sum(0.278 if ch in " .,:;ilI" else 0.333 if ch in "frt()-" else 0.833 if ch in "mWM"
                      else 0.667 if ch.isupper() else 0.556 for ch in t)*size
            x-=width*(1 if align=="end" else .5)
        val=t.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")
        self.pdf.append(f"{rgb(color)} rg BT /F{2 if bold else 1} {n(size)} Tf {n(x)} {n(self.h-y)} Td ({val}) Tj ET")
    def files(self,name):
        stream=("\n".join(self.pdf)+"\n").encode()
        objects=[
          b"<< /Type /Catalog /Pages 2 0 R >>",
          b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
          (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.w} {self.h}] /Resources "
           "<< /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>").encode(),
          b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
          b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
          b"<< /Length "+str(len(stream)).encode()+b" >>\nstream\n"+stream+b"endstream"]
        buf=bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets=[]
        for i,obj in enumerate(objects,1):
            offsets.append(len(buf))
            buf.extend(f"{i} 0 obj\n".encode()+obj+b"\nendobj\n")
        start=len(buf)
        buf.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode())
        for offset in offsets:
            buf.extend(f"{offset:010d} 00000 n \n".encode())
        buf.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode())
        return {name+".svg":("\n".join(self.svg+["</svg>"])+"\n").encode(),name+".pdf":bytes(buf)}

def coverage(report):
    c=Canvas(820,525,"Coverage of recorded key deliveries")
    c.text(30,80,"Columns identify the ten frozen document lots. Each lot contains ten documents.",11,SLATE)
    c.rect(31,99,10,10,TEAL)
    c.text(47,108,"Recorded",9,SLATE)
    c.rect(118,99,10,10,PALE)
    c.text(134,108,"Absent from this export",9,SLATE)
    c.text(221,135,"LOT",9,SLATE,True)
    for i in range(10):
        c.text(286+i*50,135,i+1,10,SLATE,True,"middle")
    for section,y,desc,detail,reps in (
        ("valid",148,"Positive sessions","One guarded delivery per tile",10),
        ("pilot",338,"Pilot pairs","One matched batch per tile",1),
        ("main",395,"Main pairs","One matched batch per tile",3)):
        info=report["phases"][section]
        c.line(30,y-7,790,y-7,MID,.7)
        c.text(30,y+7,desc,12,NAVY,True)
        count=info["observed"]
        c.text(30,y+22,f"{count} / {info['target']} "+("sessions" if section=="valid" else "document pairs"),10,TEAL,True)
        c.text(30,y+36,detail,9,SLATE)
        for rep in range(reps):
            yy=y+17*rep
            c.text(241,yy+10,("S" if section=="valid" else "R" if section=="main" else "P")+str(rep+1),9,SLATE,False,"end")
            for lot in range(1,11):
                if section=="pilot" and lot>2:
                    continue
                actual=(rep<count if section=="valid" else any(
                    x["phase"]==section and x["lot"]==lot and x["repeat"]==(rep+1 if section=="main" else 0)
                    for x in report["_tiles"]))
                c.rect(265+(lot-1)*50,yy,42,13,TEAL if actual else PALE)
    c.line(30,465,790,465,MID,.7)
    c.text(30,486,"Each positive-session row covers one enrollment. Each main row represents one repeat across all ten lots.",10,SLATE)
    c.text(30,503,"Pilot lots are separate. Earlier cumulative views add no duplicate observations.",10,SLATE)
    return c.files("coverage")

def span(low,high):
    low=min(0,low)
    high=max(0,high)
    pad=(high-low)*.08 or 1
    return (low-pad,high+pad)

def points(report,pairs):
    info=report["phases"]["main"]
    complete=info["complete"]
    c=Canvas(850,536,"Paired latency differences by lot")
    c.text(30,79,f"Main series   /   {info['observed']} of 300 document pairs   /   "+
           ("Complete paired inventory" if complete else "Descriptive prefix only"),11,SLATE)
    c.circle(35,102,2.4,BLUE)
    c.text(45,105,"One paired difference",10,SLATE)
    c.diamond(182,102,4,RUST)
    c.text(192,105,"Lot mean",10,SLATE)
    c.text(815,105,"Guarded minus control (ms)",10,NAVY,True,"end")
    c.text(30,145,"Lot",10,SLATE,True)
    for i in range(10):
        y=171+i*29
        if not i%2:
            c.rect(28,y-14,795,28,SOFT)
        c.text(39,y+4,i+1,11,NAVY,True,"middle")
    for j,(metric,title,subtitle) in enumerate((
        ("classification_ns","Classification","One document"),
        ("release_ns","Key release","One ten-document batch"),
        ("completion_ns","Controller completion","One ten-document batch"))):
        values=[p for p in pairs if p["phase"]=="main" and p["metric"]==metric]
        x=74+254*j
        width=225
        at=x+width/2
        c.text(at,131,title,12,NAVY,True,"middle")
        c.text(at,145,subtitle,9,SLATE,False,"middle")
        diffs=[v["delta_ns"]/1e6 for v in values]
        lo,hi=span(min(diffs),max(diffs))
        def axis(v):
            return x+width*(v-lo)/(hi-lo)
        c.line(axis(0),156,axis(0),448,SLATE,.9)
        for lot in range(1,11):
            y=171+29*(lot-1)
            mean=next((v["delta_ns"]/1e6 for v in report["lots"]
                       if v["phase"]=="main" and v["metric"]==metric and v["lot"]==lot),None)
            if mean is None:
                continue
            block=[v for v in values if v["lot"]==lot]
            for k,v in enumerate(block):
                shift=((k%5)-2)*3.2 if len(block)>=5 else (-6 if len(block)==1 else (k-(len(block)-1)/2)*6)
                c.circle(axis(v["delta_ns"]/1e6),y+shift,1.9,BLUE)
            c.diamond(axis(mean),y,5,WHITE)
            c.diamond(axis(mean),y,3.8,RUST)
        c.line(x,448,x+width,448,MID,.8)
        for val,alignment in ((lo,"start"),(hi,"end")):
            c.text(axis(val),465,label(val),9,SLATE,False,alignment)
        if x+35<axis(0)<x+width-35:
            c.text(axis(0),465,"0",9,NAVY,True,"middle")
    c.text(30,493,"The vertical line marks zero. Values to the right indicate longer guarded latency. Panel scales differ.",10,SLATE)
    c.text(30,511,"Marks are offset vertically to reduce overlap. A blank row has no observed pair for that lot.",10,SLATE)
    return c.files("paired-effects")

def estimates(report):
    rows=[v for v in report["paired"] if v["phase"]=="main"]
    c=Canvas(855,429,"Mean paired differences and 95% intervals")
    c.text(30,81,"Guarded minus control. Each row has an independent horizontal scale in milliseconds.",11,SLATE)
    c.text(30,117,"Endpoint",10,SLATE,True)
    c.text(270,117,"Mean and 95% interval (ms)",10,SLATE,True)
    c.text(592,117,"Mean  [lower, upper]  (ms)",10,SLATE,True)
    for i,r in enumerate(rows):
        y=150+i*45
        if not i%2:
            c.rect(27,y-21,801,43,SOFT)
        c.text(35,y-1,r["endpoint"],11,NAVY,True)
        c.text(35,y+13,f"{r['pairs']} {r['unit']} pairs",9,SLATE)
        lo,mid,hi=(r[k]/1e6 for k in ("lower_ns","delta_ns","upper_ns"))
        low,high=span(min(lo,mid),max(hi,mid))
        def axis(v):
            return 250+(v-low)/(high-low)*308
        c.line(axis(0),y-13,axis(0),y+13,SLATE,.9)
        c.line(axis(lo),y,axis(hi),y,TEAL,2)
        for val in (lo,hi):
            c.line(axis(val),y-4,axis(val),y+4,TEAL,1.5)
        c.diamond(axis(mid),y,4.7,NAVY)
        p=4 if max(abs(lo),abs(hi))<1 else 2
        c.text(590,y+4,f"{fmt(mid,p)}  [{fmt(lo,p)}, {fmt(hi,p)}]",10,NAVY,True)
    c.line(30,361,825,361,MID,.7)
    c.text(30,385,"Percentile intervals use 10,000 resamples of ten whole lots. Each lot retains its three repeats.",10,SLATE)
    c.text(30,403,"The short vertical line marks zero. Classification uses document pairs. Other endpoints use batch pairs.",10,SLATE)
    return c.files("mean-intervals")

def plots(report,pairs):
    out=coverage(dict(report,_tiles=[r for r in pairs if r["metric"]=="release_ns"]))
    if report["phases"]["main"]["observed"]:
        out.update(points(report,pairs))
    if report["phases"]["main"]["complete"]:
        out.update(estimates(report))
    return out
