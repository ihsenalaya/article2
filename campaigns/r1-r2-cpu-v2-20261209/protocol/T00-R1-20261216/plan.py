"""Balanced SHA-256 permutation within each block. One fresh Pod per control pair."""
import csv,hashlib,io,json,sys
from pathlib import Path
here=Path(__file__).resolve().parent
seed='T00-R1-20261216/R2.5/1'
def roster():
    result=[]
    for block in range(1,11):
        cases=['counter','retired','other']
        cases.sort(key=lambda c:hashlib.sha256(f'{seed}/{block}/{c}'.encode()).digest())
        for case in cases:
            result.append(dict(slot=f'T-{len(result)+1:03d}',block=str(block),case=case,
                       changed_field='status.behavior.connectAllowed' if case=='counter' else 'status.signature.signature'))
    return result
if __name__=='__main__':
    f=io.StringIO()
    w=csv.DictWriter(f,fieldnames=list(roster()[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(roster())
    if '--check' in sys.argv:assert (here/'slots.csv').read_bytes()==f.getvalue().encode()
    else:sys.stdout.write(f.getvalue())
