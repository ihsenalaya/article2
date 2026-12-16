"""Exploratory worker-local linkage only. No cross-host timing or formal admission."""
import json,re,sys,csv
from pathlib import Path
from collections import Counter
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
from kernel import match,parse
def get(p):return json.loads(p.read_bytes())
def rows(p):return list(map(json.loads,p.read_bytes().splitlines()))
def join(d):
    m=get(d/'initial.json')
    uid=m['uid']
    tr=get(d/'trace-end.json')['trace']
    status=get(d/'status.json')
    cid=status['containerStatuses'][0]['containerID'].split('//')[1]
    cg,=[l for l in tr if 'cgroup_mkdir:' in l and cid in l and uid.replace('-','_') in l]
    leaf=int(re.search(r' id=(\d+) ',cg)[1])
    exe,=[l for l in tr if 'sched_process_exec: filename=/probe ' in l]
    pid=int(re.search(r' pid=(\d+)',exe)[1])
    logs=(d/'agent.log').read_text().splitlines()
    plans=[l for l in logs if 'startup plan' in l and 'uid='+uid in l and ' leaf='+str(leaf)+' ' in l and 'ok=true' in l]
    plan={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',plans[0])}
    lo,hi=plan['from_ns'],plan['to_ns']
    rx={a['id']:dict(port=a['port'],mono=a['receive_ns']) for a in rows(d/'witness.jsonl')[1:]}
    calls=match(tr,rows(d/'probe.jsonl'),rx,logs,dict(first=dict(leaf=leaf,pid=pid)),[],(lo,hi))
    assert len(calls)==len(parse(tr))==1000
    return [dict(fixture=d.name,container=cid,plan_generation=plan['generation'],plan_lo_ns=lo,plan_hi_ns=hi,**c) for c in calls]
def main(out):
    out.mkdir(exist_ok=True,parents=True)
    stats=Counter()
    with (out/'local.csv').open('w',newline='') as f:
        writer=None
        for d in sorted((root/'challenges').iterdir()):
            try:ms=join(d)
            except Exception as exc:
                print(d.name,type(exc).__name__,str(exc)[:75])
                stats['unlinked_fixtures']+=1
                continue
            if writer is None:
                writer=csv.DictWriter(f,fieldnames=ms[0],lineterminator='\n')
                writer.writeheader()
            writer.writerows(ms)
            stats['linked_fixtures']+=1
            for c in ms:
                stats['linked']+=1
                if c['port']==32181 and c['pilot_receipt_ns']:stats['forbidden_receipt_'+c['phase']]+=1
                if c['verdict']=='missing':stats['missing_hook']+=1
                if abs(c['user_ns']-c['kernel_ns'])>2000000:stats['local_budget_exceeded']+=1
    print(dict(stats))
if __name__=='__main__':main(Path(sys.argv[1]))
