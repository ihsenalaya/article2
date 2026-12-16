"""Recompute selected and complete formal records from a clean Git export."""
from verify import *
import subprocess as sp, filecmp
def compare_tree(actual,expected):
    a={p.relative_to(actual):p.read_bytes() for p in actual.rglob('*') if p.is_file()}
    b={p.relative_to(expected):p.read_bytes() for p in expected.rglob('*') if p.is_file()}
    assert a==b,expected.name
def replay(out,minimum=1):
    out.mkdir(exist_ok=True,parents=True)
    sp.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=here,check=True)
    ev=rows(here,'ledger')
    selected=[r for r in ev if r['event']=='verified' and int(r['slot'][2:])>=minimum]
    for e in selected:
        slot=e['slot'];d=here/'records'/slot
        sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
        sealed,=[r for r in ev if r['slot']==slot and r['event']=='sealed']
        assert hashlib.sha256((d/'original.sha256').read_bytes()).hexdigest()==sealed['digest']
        output=out/slot
        verify(d,output)
        assert hashlib.sha256((output/'summary.json').read_bytes()).hexdigest()==e['summary']
        compare_tree(output,here/'analysis'/slot)
    print(len(selected),'verified starts replayed with byte-identical analyses')
if __name__=='__main__':replay(Path(sys.argv[1]),int(sys.argv[2]) if len(sys.argv)>2 else 1)
