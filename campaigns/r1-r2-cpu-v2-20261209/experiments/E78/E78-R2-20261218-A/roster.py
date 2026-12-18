"""E78 roster. Units are passes of one configuration over the five applications (one Pod per application, one after the other); the configuration is switched at the start of a unit.

 P-<cfg>   probe units (configurations C2, C3, C4: the witness probes of executions and files, natively then under the rules), in a seeded random order;
 B<nn>-<cfg> performance units: block nn runs the five configurations in a seeded random order, and inside a unit the five applications in a seeded random order.

The calibration slots (`pilot.csv`, never counted) run before the freeze: one performance slot of every configuration (each on another application) and one probe slot of every probed
configuration, to prove the whole path once on this bench. The number of blocks is fixed before the freeze from the run-to-run variation measured in a development block (see the README)."""
from pathlib import Path
import csv,json,hashlib,random,sys
FAMILY='E78-R2-20261218'
_here=Path(__file__).resolve().parent
HERE=_here if _here.parent.name=='protocol' else _here.parents[2]/'protocol'/_here.name
ARMS=('revision',)
FIELDS=('slot','unit','block','version','condition','mode','pod','generations','app','kind','member')
APPS=('nginx','postgres','redis','inference','compile')
CONFIGS=('C0','C1','C2','C3','C4')
PROBE_CONFIGS=('C2','C3','C4')
def _rows(name):
    with (HERE/name).open(newline='') as fp:return list(csv.DictReader(fp))
def _row(r,**more):
    return dict(r,mode=r['kind'],poll_ms='',watch='',**more)
def roster():
    return [_row(r) for r in _rows('slots.csv')]
def pilots():
    return [_row(r) for r in _rows('pilot.csv')]
def units():
    seen=[];count={}
    for r in roster():
        if r['unit'] not in count:seen.append(r['unit']);count[r['unit']]=0
        count[r['unit']]+=1
    return [dict(unit=u,kind='block',concurrency=1,size=count[u]) for u in seen]
def by_unit():
    out={}
    for r in roster():out.setdefault(r['unit'],[]).append(r)
    return out
def blocks():
    import rcfg;return rcfg.PERF_BLOCKS
def _perm(rng,items):
    x=list(items);rng.shuffle(x);return x
def generate(perf_blocks):
    """slots.csv rows: probe units first, then the performance blocks."""
    rng=random.Random('E78-R2-20261218/roster-v1')
    rows=[];n=0
    def add(unit,block,cfg,kind,app):
        nonlocal n
        n+=1
        rows.append(dict(slot='E78-%03d'%n,unit=unit,block=block,version='revision',condition=cfg,kind=kind,mode=kind,pod=n,generations=1,app=app,member=len([r for r in rows if r['unit']==unit])+1))
    for cfg in _perm(rng,PROBE_CONFIGS):
        for app in _perm(rng,APPS):add('P-'+cfg,0,cfg,'probe',app)
    for b in range(1,perf_blocks+1):
        for cfg in _perm(rng,CONFIGS):
            for app in _perm(rng,APPS):add('B%02d-%s'%(b,cfg),b,cfg,'perf',app)
    return rows
def generate_pilots():
    """Calibration slots in the order run (grouped by configuration to limit switches)."""
    plan=[('C0','perf','nginx'),('C1','perf','postgres'),('C2','perf','redis'),('C2','probe','nginx'),('C3','perf','inference'),('C3','probe','compile'),('C4','perf','compile'),('C4','probe','inference')]
    return [dict(slot='EP-%02d'%(i+1),unit='EP',block=0,version='revision',condition=c,kind=k,mode=k,pod=100+i+1,generations=1,app=a,member=i+1,formal=0) for i,(c,k,a) in enumerate(plan)]
def check():
    import rcfg
    rows=roster()
    key=lambda r:(r['slot'],r['unit'],r['condition'],r['kind'],r['app'])
    assert [key(r) for r in rows]==[key(r) for r in generate(rcfg.PERF_BLOCKS)],'roster is not the generated one'
    assert len(rows)==len(PROBE_CONFIGS)*len(APPS)+rcfg.PERF_BLOCKS*len(CONFIGS)*len(APPS),'slot count'
    assert all(int(r['generations'])==1 and r['version']=='revision' for r in rows),'fields'
    for u,members in by_unit().items():
        assert sorted(m['app'] for m in members)==sorted(APPS),'every application once in '+u
        assert len({m['condition'] for m in members})==1 and len({m['kind'] for m in members})==1,'one configuration per unit'
    for b in range(1,rcfg.PERF_BLOCKS+1):
        assert sorted(r['condition'] for r in rows if r['block']==str(b) and r['member']=='1')==sorted(CONFIGS),'every configuration once in block %d'%b
    ps=pilots()
    assert all(r['formal']=='0' and int(r['pod'])>=101 for r in ps),'pilot is formal'
    assert [key(r) for r in ps]==[key(r) for r in generate_pilots()],'pilot plan'
    return len(rows)
if __name__=='__main__':
    import rcfg
    if '--check' in sys.argv:print('%d planned slots in %d units, no measurements'%(check(),len(units())))
    elif '--pilots' in sys.argv:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS+('formal',))
        for r in generate_pilots():w.writerow([r[k] for k in FIELDS]+[r['formal']])
    else:
        w=csv.writer(sys.stdout,lineterminator='\n');w.writerow(FIELDS)
        for r in generate(rcfg.PERF_BLOCKS):w.writerow([r[k] for k in FIELDS])
