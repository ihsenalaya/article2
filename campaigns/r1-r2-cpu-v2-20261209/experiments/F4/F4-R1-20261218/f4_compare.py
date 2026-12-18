"""F4 descriptive comparisons from 48 prequalified, raw generator outputs. Offline only."""
import argparse,csv,hashlib
from pathlib import Path
from statistics import mean,stdev
from itertools import product
from math import sqrt
from f4_metrics import validate
from f4_plan import roster,CONCURRENCY

def require(test,reason):
    if not test:raise ValueError(reason)

def calculate(rows):
    by_key={(d['block'],d['user_cpus'],d['observation'],d['concurrency']):d for d in rows}
    keys=set(product([1,2,3],(2,8),('ON','OFF'),CONCURRENCY))
    require(len(rows)==len(by_key)==48 and set(by_key)==keys,'expected the complete design')
    for axis in ['cpus','tracking']:
        levels=('ON','OFF') if axis=='cpus' else (2,8)
        for fixed,c in product(levels,CONCURRENCY):
            pair=[((i,2,fixed,c),(i,8,fixed,c)) if axis=='cpus' else
                  ((i,fixed,'OFF',c),(i,fixed,'ON',c)) for i in [1,2,3]]
            for metric in ('cpu_us_per_attempt','completed_per_second','attempts','completed','errors'):
                a=[by_key[k][metric] for k,h in pair]
                b=[by_key[h][metric] for k,h in pair]
                d=[y-x for x,y in zip(a,b)]
                radius=4.30265273*stdev(d)/sqrt(3)
                yield dict(contrast='8 minus 2' if axis=='cpus' else 'ON minus OFF',
                           fixed_observation=fixed if axis=='cpus' else '',
                           fixed_user_cpus=fixed if axis=='tracking' else '',concurrency=c,
                           metric=metric,n_blocks=3,baseline_mean=mean(a),comparison_mean=mean(b),
                           delta_block1=d[0],delta_block2=d[1],delta_block3=d[2],
                           mean_delta=mean(d),low95=mean(d)-radius,high95=mean(d)+radius)

def write(path,rows):
    with path.open('x',encoding='utf-8',newline='') as f:
        out=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n')
        out.writeheader()
        out.writerows(rows)

def replay(index,destination,archive=None):
    base=archive.resolve() if archive is not None else index.parent.resolve()
    with index.open(encoding='utf-8',newline='') as f:raw=list(csv.DictReader(f))
    lookup={r['slot']:r for r in raw}
    require(len(lookup)==len(raw)==48 and set(lookup)=={d['slot'] for d in roster()},'missing or duplicated slot')
    rows=[]
    for field in ('attempt','uid','stdout_sha256'):
        require(len({x[field] for x in raw if x[field]})==48,'duplicate or missing '+field)
    for row in roster():
        rec=lookup[row['slot']]
        require(rec['qualification']=='passed','requires separate qualification')
        p=(base/rec['stdout_path']).resolve()
        require(p.is_relative_to(base),'unexpected path')
        data=p.read_bytes()
        require(hashlib.sha256(data).hexdigest()==rec['stdout_sha256'],'stdout hash')
        facts=validate(data,row['concurrency'],row['attempts_per_worker'])
        require(facts['attempts']==row['attempts'],'attempts')
        rows.append({**{k:row[k] for k in ('slot','block','user_cpus','observation')},
                     **{k:rec[k] for k in ('attempt','uid','stdout_sha256')},**facts})
    diff=list(calculate(rows))
    destination.mkdir(parents=True,exist_ok=False)
    write(destination/'trials.csv',rows)
    write(destination/'paired.csv',diff)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('index',type=Path)
    p.add_argument('destination',type=Path)
    p.add_argument('--archive',type=Path)
    q=p.parse_args()
    replay(q.index,q.destination,q.archive)
