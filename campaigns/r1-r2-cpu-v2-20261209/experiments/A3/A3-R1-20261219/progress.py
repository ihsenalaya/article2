"""Reopen the entire accepted prefix from raw bytes. Preserve checkpoint snapshots."""
import argparse, csv
from pathlib import Path
import a3_analysis
import verify

def progress(root):
    paths=[p.parent for p in (root/'sessions').glob('*/attempts/*/result.json')]
    ordered=sorted(((verify.get(p/'result.json'),p) for p in paths),key=lambda pair:pair[0]['utc'])
    result=[]
    uids=set()
    for r,p in ordered:
        if r['phase']!='primary' or r['status']!='accepted':
            continue
        verify.need(r['slot']==len(result)+1 and verify.get(p/'cleanup.json')['cleared'],'wave order')
        v=verify.replay(p)
        verify.need(v==verify.get(p/'qualified.json'),'replay')
        m=[a3_analysis.measure(row) for row in v['rows']]
        n=len(m)
        uids.update(x['uid'] for x in m)
        verify.need(len(uids)==n+sum(x['n'] for x in result),'UID reuse')
        result.append(dict(slot=r['slot'],attempt=r['id'],concurrency=r['concurrency'],repetition=r['repetition'],
            n=n,total=len(uids),complete=sum(not x['missing'] for x in m),
            identities=sum(x['total_ns']==x['pre_ns']+x['residual_ns'] for x in m),
            over_1s=sum(x['over_1s'] for x in m),api_logs=sum(x['api'] for x in v['details']),
            cri_logs=sum(x['cri'] for x in v['details']),exchanges=sum(x['observed'] for x in v['clocks'])))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--root',type=Path,default=Path(__file__).parent)
    p.add_argument('dest',type=Path)
    args=p.parse_args()
    rows=progress(args.root)
    if not rows:raise SystemExit('empty prefix')
    with args.dest.open('x',encoding='utf8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    print(rows[-1]['slot'],rows[-1]['total'],sum(r['complete'] for r in rows))
