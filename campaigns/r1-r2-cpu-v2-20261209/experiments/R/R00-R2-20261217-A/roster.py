"""R roster. 240 revocation slots in 20 blocks of 12; every block holds each of the six conditions once per arm.

The slot order is the frozen `slots.csv` of the protocol (hashed order, seed R00-R1-20261216/cross-over-v1). The twelve calibration
slots RP-01..RP-12 of `pilot.csv` are run before the formal slots and are never counted. A block is the unit of work: it is either
complete or it is repeated as a new series."""
from pathlib import Path
import csv,json,hashlib,sys
FAMILY='R00-R2-20261217'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('baseline','revision')
MODES=('poll-500','poll-1000','poll-2000','poll-5000','poll-10000','watch-10000')
FIELDS=('slot','block','version','condition','mode','poll_ms','watch','report_s','grid_ms','samples','gate')
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def roster():
    return [dict(r,unit='B-%02d'%int(r['block']),member=i%12+1) for i,r in enumerate(_rows('slots.csv'))]
def pilots():
    return [dict(r,unit='RP',member=i+1) for i,r in enumerate(_rows('pilot.csv'))]
def units():
    return [dict(unit='B-%02d'%b,kind='block',concurrency=1,size=12) for b in range(1,21)]
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def check():
    rows=roster()
    assert len(rows)==240 and [r['slot'] for r in rows]==['R-%03d'%i for i in range(1,241)],'roster order'
    conditions=json.loads((HERE/'conditions.json').read_bytes())
    for b in range(1,21):
        block=rows[12*(b-1):12*b]
        assert {(r['version'],r['condition']) for r in block}=={(a,m) for a in ARMS for m in MODES},'unbalanced block %d'%b
        assert all(int(r['block'])==b for r in block),'block number'
    for r in rows:
        flags=conditions['conditions'][r['version']][r['condition']]
        assert flags[0]=='--poll-interval=%sms'%r['poll_ms'] and flags[2]=='--watch-revocation=%s'%('true' if r['watch']=='1' else 'false'),'flags '+r['slot']
        assert r['mode']=='enforce' and int(r['grid_ms'])==500 and int(r['samples'])==241,'grid '+r['slot']
    for r in pilots():
        assert r['formal']=='0','pilot is formal'
    assert len(pilots())==12 and {(r['version'],r['condition']) for r in pilots()}=={(a,m) for a in ARMS for m in MODES},'pilot coverage'
    return len(rows)
if __name__=='__main__':
    if '--check' in sys.argv:print('%d planned slots in 20 blocks, no measurements'%check())
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in roster():w.writerow([r[k] for k in FIELDS])
