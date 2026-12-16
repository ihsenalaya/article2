"""One operator check at a specified block boundary. Never reserves a slot or signals any process."""
from estimate_clock import *
from arm_scope import commit
from supervisor import Limits
import sys
def assess():
    obs=check()
    pts=list(csv.DictReader((r/'clock-trend.csv').read_text().splitlines()))
    span=obs['block_s']
    pairs=[(float(b['difference_s'])-float(a['difference_s']),a['utc'],b['utc']) for i,b in enumerate(pts) for a in pts[max(i-31,0):i] if 0<float(b['wall_s'])-float(a['wall_s'])<=span]
    size,lo,hi=max(pairs)
    limit=Limits(0,0,300).tolerance
    obs.update(peak_increment_s=round(size,6),peak_from_utc=lo,peak_to_utc=hi,remaining_s=round(limit-obs['difference_s'],6),tolerance_s=limit)
    return obs
r=Path(os.environ['R']);x=Path(os.environ['X'])
if __name__=='__main__':
    if len(sys.argv)==1:print(assess());exit()
    target=int(sys.argv[1])
    assert 0<target<120 and target%4==0 and __debug__
    for tick in range(5000):
        if (x/'HOLD.json').exists() or (r/'releasing').exists() or (r/'finished').exists():break
        lines=(x/'ledger.jsonl').read_bytes().splitlines(keepends=True)
        if len(lines)>3*target:break
        if len(lines)==3*target and lines[-1].endswith(b'\n'):
            e=json.loads(lines[-1])
            assert e['event']=='verified' and e['slot']==f'SR3-{target:03d}'
            obs=assess()
            recent=all(p>obs['difference_s'] for p in obs['projected_s'])
            print(obs,flush=True)
            if recent and obs['remaining_s']<=obs['peak_increment_s']:
                assert len((x/'ledger.jsonl').read_bytes().splitlines())==3*target
                commit(x/'HOLD.json',dict(kind='operator safety hold between blocks',after=e['slot'],reason='Remaining controller clock headroom cannot cover an observed drift increment within the next block allowance. No trial failed this clock check.',**obs))
                print('hold recorded before next block',flush=True)
            break
        time.sleep(0.1)
