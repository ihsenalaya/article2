"""Additional independent custody, negative-control and trial-integrity checks."""
from pathlib import Path
import collections,json,hashlib,csv,sys
from datetime import datetime
import statistics
root=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_bytes())
def rows(p):return list(map(json.loads,p.read_bytes().splitlines()))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,r):p.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
def main(out):
    out.mkdir(exist_ok=True,parents=True)
    complete=[o['slot'] for o in rows(root/'ledger.jsonl') if o['event']=='reserved']
    overview=[];deltas=[];thread_sources=collections.Counter()
    totals=collections.Counter()
    for slot in complete:
        d=root/'records'/slot
        a=root/'analysis'/slot
        obj=read(a/'summary.json')
        ss=read(d/'slot.json')
        assert obj['trial']==ss['trial']
        assert obj['condition']==ss['condition']
        assert not read(d/'agent-after.json')['restarts']
        assert read(d/'agent-after.json')==read(d/'agent-before.json')
        for side in ['before','after']:
            data=read(d/(side+'.json'))['data']
            counts=[len(data[k]) for k in ('file_rules','net_rules','exec_rules')]
            assert counts==([1,9,0] if slot=='S-063' and side=='after' else [0]*3)
        received=rows(d/'receiver.jsonl')
        controls=[r['marker'] for r in received if '/' not in r['marker']]
        assert sorted(controls)==sorted([ss['name']+'-'+stage+'-'+str(port) for stage in ['before','after'] for port in [32181,32182]])
        verdict=rows(d/'verdicts.jsonl')[-1]
        assert verdict['verdict']['valid'] and verdict['euid']!=0 and verdict['rc']==0
        assert verdict['rv']==obj['report']
        t=read(d/'T-active.json')['status']
        assert not t.get('dropCount',0) and not t.get('eventsDroppedSinceLastEvidence',0)
        calls=list(csv.DictReader((a/'calls.csv').open()))
        assert len(calls)==1000 and len({c['marker'] for c in calls})==1000
        widths=[];delay=[];failed=0
        for c in calls:
            widths.append(int(c['width_ns']))
            delay.append(abs(int(c['kernel_ns'])-int(c['user_ns'])))
            thread_sources[c['tid_source']]+=1
            if c['verdict']=='missing':totals['missing_'+c['phase']]+=1
            if c['errno'] not in ['0','1']:failed+=1
            if c['verdict']=='deny':assert c['errno']=='1' and not c['pilot_receipt_ns']
        widths.extend(int(c['width_ns']) for c in csv.DictReader((a/'timeline.csv').open()))
        cand=rows(d/'candidates.jsonl')
        assert sum(c['reason']=='eligible_capture' for c in cand)==1
        assert cand[-1]['reason']=='eligible_capture'
        hist=collections.Counter(c['reason'] for c in cand)
        totals['representative_differs']+=int(str(obj['leaf'])!=str(obj['representative']))
        totals['interrupted_or_network']+=failed
        totals['receipts']+=len(received)-4
        totals['executed']+=len(calls)
        totals['starts']+=1
        totals['clean']+=int(obj['after']==0)
        totals['kernel_missing']+=1000-len(calls)
        totals['local_budget_overrun']+=sum(x>2000000 for x in delay)
        totals['cross_host_budget_overrun']+=sum(x>50000000 for x in widths)
        overview.append(dict(slot=slot,trial=obj['trial'],boot=obj['boot'],version=obj['version'],condition=obj['condition'],application=obj['leaf'],
            representative=obj['representative'],issuer=read(d/'issuer.json')['verified'],signature=verdict['verdict']['valid'],candidate_count=len(cand),rejected=len(cand)-1,
            waiting_for_probe=hist['probe_not_running'],report_not_bracketed=hist['report_not_bracketed'],kernel_calls=len(calls),
            unknown_verdict=obj['unobserved'],interruptions=failed,max_width_ns=max(widths),max_local_entry_gap_ns=max(delay),before_rules=obj['before'],after_rules=obj['after'],
            config_rows_after=len(read(d/'after.json')['data']['all_configs']),restarts=read(d/'agent-after.json')['restarts']))
    totals['distinct_boot_ids']=len({o['boot'] for o in overview})
    with (out/'quality.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=overview[0],lineterminator='\n');w.writeheader();w.writerows(overview)
    save(out/'quality.json',dict(totals=totals,host_thread_sources=thread_sources,max_cross_host_ns=max(r['max_width_ns'] for r in overview),max_local_ns=max(r['max_local_entry_gap_ns'] for r in overview)))
if __name__=='__main__':main(Path(sys.argv[1]))
