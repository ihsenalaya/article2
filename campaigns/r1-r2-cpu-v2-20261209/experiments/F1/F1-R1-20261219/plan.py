"""F1/B6 registration. Immutable order of each complete randomized block."""
import csv, io, random
from pathlib import Path
ROOT=Path(__file__).resolve().parent
SEED=2026121901
VARIANTS=('original','inherited')
MODES=('C0','C1','C2','C3')
def roster():
    rng=random.Random(SEED)
    for block in range(1,31):
        cells=[(v,m) for v in VARIANTS for m in MODES]
        rng.shuffle(cells)
        for pos,(v,m) in enumerate(cells,1):
            yield dict(block=block,position=pos,variant=v,mode=m,attempted=2000)
def order(b):
    return [dict(variant=r['variant'],mode=r['mode']) for r in roster() if r['block']==b]
def encode():
    out=io.StringIO()
    rows=list(roster())
    w=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return out.getvalue().encode()
if __name__=='__main__':
    dest=ROOT/'roster.csv'
    if not dest.exists():dest.write_bytes(encode())
    if dest.read_bytes()!=encode():raise ValueError('roster mismatch')
    print('30 blocks, 240 observations, 480000 launch attempts')
