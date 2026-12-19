"""Fifteen primary waves in the original order. One deployment per position."""
import csv, io, itertools
from pathlib import Path
def slots():
    return [dict(slot=i,concurrency=n,repetition=r) for i,(n,r) in enumerate(
            itertools.product((1,10,50),range(1,6)),1)]
def encode():
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=['slot','concurrency','repetition'],lineterminator='\n')
    w.writeheader()
    w.writerows(slots())
    return out.getvalue().encode()
if __name__=='__main__':
    if (Path(__file__).parent/'roster.csv').read_bytes()!=encode():raise ValueError('roster mismatch')
    print(len(slots()),'series,',sum(x['concurrency'] for x in slots()),'launches')
