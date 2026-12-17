"""Identify the S1 starts of R4-H that may be counted once in the R2.8 extension. Read-only."""
import csv,hashlib,json,os,sys
from pathlib import Path
C=Path(os.environ['C']);H=C/'experiments/S/S00-R4-20261216-H'
slots=list(csv.DictReader((C/'protocol/S00-R4-20261216-H/slots.csv').open()))
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
rows=[]
for r in slots:
    if r['version']!='revision' or r['condition']!='S1':continue
    d=H/'analysis'/r['slot'];res=json.loads((d/'result.json').read_text());sm=json.loads((d/'summary.json').read_text())
    stages={x['stage'] for x in csv.DictReader((d/'timeline.csv').open())}
    ok=(res['classification']=='no_observed_effect' and res['valid'] is True and sm['calls']==1000 and sm['verifier'] is True
        and sm['pre_receipts']==0 and sm['post_receipts']==0 and sm['after']==0 and sm['before']==0
        and r['mode']=='enforce' and r['launcher']=='0' and r['probe_period_ms']=='20' and r['delay_ms']=='0' and r['concurrency']=='1'
        and {'created','exec'}<=stages and (H/'records'/r['slot']/'original.sha256').is_file())
    rows.append(dict(slot=r['slot'],block=r['block'],uid=sm['uid'],trial=sm['trial'],eligible=ok,result_sha256=sha(d/'result.json'),raw_custody_sha256=sha(H/'records'/r['slot']/'original.sha256')))
elig=[x for x in rows if x['eligible']]
for i,x in enumerate(elig):
    x['assigned']='delay_0ms' if i<20 else 'concurrency_1' if i<25 else 'unused'
w=csv.DictWriter(sys.stdout,fieldnames=list(elig[0]),lineterminator='\n');w.writeheader()
for x in elig:w.writerow(x)
print('# total revision S1 in H:',len(rows),'eligible:',len(elig),file=sys.stderr)
for k in ('delay_0ms','concurrency_1','unused'):print('#',k,sum(x['assigned']==k for x in elig),file=sys.stderr)
bad=[x['slot'] for x in rows if not x['eligible']];print('# not eligible:',bad,file=sys.stderr)
