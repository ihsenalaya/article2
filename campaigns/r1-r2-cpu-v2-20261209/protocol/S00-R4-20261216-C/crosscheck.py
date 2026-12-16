"""Cross-check S00-R2 diagnostics from the experiment folder. No network access."""
import csv,json,sys
from pathlib import Path
from collections import Counter
root=Path(sys.argv[1])
def require(ok,why):
    if not ok: raise ValueError(why)
def index(name):
    with (root/'audit/results'/name).open(newline='') as f:
        out={}
        for r in csv.DictReader(f):
            k=r['marker']
            require(k not in out,('duplicate',name,k))
            out[k]=r
        return out
a,b=index('local.csv'),index('joins.csv')
require(a.keys()<=b.keys(),'unaccounted first-method rows')
fields=dict(host_pid='pid',namespace_tid='ns_tid',kernel_ns='entry_ns',kernel_exit_ns='exit_ns',user_return_ns='return_ns')
for key in 'fixture container host_tid leaf port user_ns errno pilot_receipt_ns plan_generation plan_lo_ns plan_hi_ns hook_ns'.split():fields[key]=key
errors=Counter()
for k,x in a.items():
    y=b[k]
    errors.update(s for s,t in fields.items() if x[s]!=y[t])
    if {'missing':'','deny':'1','allow':'0'}[x['verdict']]!=y['decision']:errors['decision']+=1
    if {'pre':'before','post':'after','boundary':'boundary'}[x['phase']]!=y['first_plan']:errors['phase']+=1
counts=Counter()
seen=set()
for d in sorted((root/'challenges').iterdir()):
    read=lambda p:[json.loads(s) for s in (d/p).read_text().splitlines()]
    probe=read('probe.jsonl')
    header,*witness=read('witness.jsonl')
    received={r['id']:r for r in witness}
    require(len(received)==len(witness),'duplicate receipt')
    planned={f"{header['trial']}/{i:04d}/{port}" for i in range(500) for port in [32181,32182]}
    require({c['id'] for c in probe}==planned and len(probe)==1000,'bad design')
    require(received.keys()<=planned and not seen.intersection(planned),'unmatched markers')
    seen.update(planned)
    for c in probe:
        k=c['id']
        r=b[k]
        require(r['fixture']==d.name and int(r['port'])==c['port']==int(k.split('/')[-1]),'bad binding')
        require(int(r['errno'])==c['connect_errno'] and int(r['user_ns'])==c['begin_ns'] and int(r['return_ns'])==c['return_ns'],'user mismatch')
        require(bool(r['pilot_receipt_ns'])==(k in received),'witness mismatch')
        if k in received:
            w=received[k]
            require(w['port']==c['port'] and int(r['pilot_receipt_ns'])==w['receive_ns'] and not c['connect_errno'],'receipt mismatch')
            if w['port']==32181:
                counts['received_32181']+=1
                if k not in a: counts['received_32181_secondary_only']+=1
        require(r['entry_ns'] and r['exit_ns'] and r['host_tid'],'missing kernel data')
        require(int(r['user_ns'])-1000<=int(r['entry_ns'])<=int(r['exit_ns'])<=int(r['return_ns'])+1000,'syscall bracket')
        require(abs(int(r['entry_ns'])-int(r['user_ns']))<=2000000,'local timing budget')
        if r['decision']=='': counts['no_linked_hook']+=1
require(seen==b.keys() and len(seen)==38000,'scope mismatch')
print(json.dumps(dict(diagnostic_only=True,shared=len(a),secondary_only=len(b)-len(a),
    secondary_only_fixtures=sorted({b[k]['fixture'] for k in b.keys()-a.keys()}),
    differences=errors,observations=counts),indent=2,sort_keys=True))
require(not errors,'cross-method discrepancy')
