"""Fixed HCPU rehearsal and candidate E10 allocation. No infrastructure operations."""
from common import FAMILIES,EXPECTED
import random,json
def orders():
    rng=random.Random(60001)
    for phase,blocks in [('pilot',[(0,1),(0,2)]),('main',[(i,b) for i in range(1,4) for b in range(1,11)])]:
        rng.shuffle(blocks)
        for rep,lot in blocks:
            sequence=['guard','control']
            rng.shuffle(sequence)
            for position,arm in enumerate(sequence):
                yield phase,rep,lot,position,arm
def plan():
    return dict(status='PROPOSED_ONLY',gpu_authorized=False,seed=60001,
        software_cases=[dict(slot=f'F-{case}-{i:02d}',family=f,case=case,software_reason=EXPECTED[case])
            for i in range(10) for f,cases in FAMILIES.items() for case in cases],
        cost_blocks=[dict(slot=f'{phase}-{i}-{lot:02d}-{arm}',phase=phase,rep=i,lot=lot,position=pos,
                          arm=arm,requests=10) for phase,i,lot,pos,arm in orders()],
        hardware=dict(pilot_pairs=20,main_pairs=300,main_requests=600,distinct_vtpm_signatures=1000,
            gpu_count=1,dtype='bfloat16',engine_order=['transformers','vllm'],temperature=0,
            batch_count=10,documents_per_batch=10,unit_of_resampling='whole batch',resamples=10000,
            precision_target_fraction_of_control=0.01,automatic_extension=False))
if __name__=='__main__':print(json.dumps(plan(),indent=2,sort_keys=True))
