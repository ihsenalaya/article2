"""F4 draft. Emit records only. No cluster client or benchmark runner."""
import csv
from hashlib import sha256
import sys

SEED = 'F4-R2.7-draft-20261219-01'
CONCURRENCY = (1, 2, 4, 8)
N = 1500

def plan():
    for block in (1, 2, 3):
        profiles = (2,8) if block != 2 else (8,2)
        levels = sorted(CONCURRENCY, key=lambda x: sha256(f'{SEED}/{block}/{x}'.encode()).digest())
        for size in profiles:
            # Alternate the order of the adjacent ON/OFF pair. Use identical
            # orders at both CPU settings within a replication block.
            for j,c in enumerate(levels):
                modes = ('ON','OFF') if (block+j)%2 else ('OFF','ON')
                for state in modes:
                    yield dict(slot=f'F4-B{block}-P{size}-{state}-C{c}',block=block,
                               node='runtimeguard-worker-a',online=8,user_cpus=size,
                               user_mask='0-1' if size==2 else '0-7',
                               observation=state,agent='audit',op='exec',concurrency=c,
                               attempts_per_worker=N,attempts=N*c,
                               argv=f'/perf-workload --op=exec --n={N} --concurrency={c}',
                               stage='proposed')

def roster():
    return [dict(order=i,**v) for i,v in enumerate(plan(),1)]

if __name__=='__main__':
    data=roster()
    w=csv.DictWriter(sys.stdout,fieldnames=data[0],lineterminator='\n')
    w.writeheader()
    w.writerows(data)
