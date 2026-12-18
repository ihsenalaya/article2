"""Verify the public E10 export. This program never runs the acquisition controller."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
import check_gpu,check_inference
P=Path(__file__).resolve().parent
C=P.parents[1]
R=C/'experiments/HCPU'/P.name
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def load(f):return json.loads(f.read_bytes())
def need(ok,name):
    if not ok:raise ValueError(name)
def replay():
    hashes=load(P/'manifest.json')
    for rel,digest in hashes.items():
        f=C/rel
        need(f.is_file() and f.resolve()==f and f.is_relative_to(C) and sha(f)==digest,rel)
    proof=load(R/'provenance.json')
    gpu=load(P/'gpu-session.json')
    cohort=load(P/'inference-session.json')
    need(sha(P/'gpu-plan.json')==gpu['device_plan_sha256']==load(R/'gpu.json')['schedule_sha256'],'device roster')
    need(sha(P/'gpu-session.json')==load(R/'gpu-closure.json')['schedule_sha256'],'session')
    need(sha(P/'trial_probe.py')==gpu['predicate_sha256'],'probe')
    need(sha(P/'receipt_time.py')==gpu['receipt_time_sha256']==cohort['receipt_time_sha256'],'timing')
    for n,r in [('D10',cohort),('D12',gpu)]:
        row=proof['measured_assets'][n]
        link='controller_sha256' if n=='D12' else 'session_sha256'
        need(row[link]==r[link] and row['bundle_sha256']==r['assets_sha256'],n)
    ledger=load(R/'inference.json')['detail']
    need([r['slot']for r in ledger if r['series']=='D10']==[s for k in cohort['cohorts'] for s in k['ordered_slots']],'D10 order')
    inventory=load(R/'gpu.json')['observations']
    need([(r['slot'],r['arm'],r['pair'])for r in inventory]==[(q['slot'],q['arm'],q['pair'])for q in load(P/'gpu-plan.json')['slots']],'D12 order')
    need(len({r['pod_uid_sha256'] for r in ledger+inventory})==40,'cross-series UID reuse')
    return dict(inference=check_inference.run(R),device=check_gpu.run(R),committed_files=len(hashes))
if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('--tests',action='store_true')
    ns=args.parse_args()
    print(json.dumps(replay(),sort_keys=True))
    if ns.tests:
        for name in ('test_receipt_time.py','network-next/test_counterfactual.py','network-next/test_projection.py',
                     'network-next/review/test_check.py','network-next/test_external_ports.py'):
            subprocess.run([sys.executable,'-B',P/name],check=True)
