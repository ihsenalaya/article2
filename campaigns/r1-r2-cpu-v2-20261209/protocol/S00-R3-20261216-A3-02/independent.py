"""Public cross-check for the SR3 schema. Separate from the collection controller."""
import csv,json,hashlib,sys
from pathlib import Path
from collections import Counter
from datetime import datetime
HERE=Path(__file__).resolve().parent
def check(ok,why):
    if not ok:raise ValueError(why)
def data(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def table(p):
    with p.open(newline='') as f:return list(csv.DictReader(f))
def records(p):return list(map(json.loads,p.read_bytes().splitlines()))
def freeze(d,name):
    files={}
    for l in (d/name).read_text().splitlines():
        h,f=l.split('  ',1)
        p=d/f
        check(f not in files and p.resolve().is_relative_to(d.resolve()) and not p.is_symlink() and sha(p)==h,'bad digest '+f)
        files[f]=h
    check(files,'empty index')
    return files
def plan():
    manifest=data(HERE/'manifest.json')
    check(manifest['id']==HERE.name and manifest['slots_sha256']==sha(HERE/'slots.csv'),'roster digest')
    slots=table(HERE/'slots.csv')
    check(len(slots)==120,'roster size')
    for i,r in enumerate(slots):
        check((r['slot'],int(r['block']),r['mode'],r['probe_period_ms'],r['delay_ms'])==
            (f'SR3-{i+1:03d}',i//4+1,'enforce','20','0'),'plan row')
        if i%4==0:check({(a['version'],a['condition']) for a in slots[i:i+4]}==
            {(v,c) for v in ['baseline','revision'] for c in ['S1','S2']},'arm substitution')
    return slots
def ledger(slots,events):
    check(len(events)==3*len(slots)==360,'ledger count')
    seen=set()
    last=None
    for i,s in enumerate(slots):
        a,b,c=events[i*3:i*3+3]
        check([x['event'] for x in (a,b,c)]==['reserved','sealed','verified'],'hold or gap')
        for x in (a,b,c):
            utc=datetime.fromisoformat(x['utc'])
            check(utc.tzinfo and (last is None or last<=utc) and x['slot']==s['slot'],'time or slot')
            last=utc
        check(a['series']==HERE.name and a['trial'] not in seen,'foreign or repeated reservation')
        seen.add(a['trial'])
        for k in ('series','slot','trial','condition','version','name','reference'):check(a[k]==b[k],'seal')
        for k in ('condition','version'):check(a[k]==s[k],'arm')
def window(entry,lo,hi):
    check(0<=hi-lo<=2_000_000,'activation width')
    return 'pre' if entry+1000<lo else ('post' if entry-1000>hi else 'boundary')
def interval(low,high):
    check(0<=high-low<=50_000_000,'TQ1 width')
def index(items,k):
    result={r[k]:r for r in items}
    check(len(result)==len(items),'duplicate '+k)
    return result
def calls(trial,stream,probe,rx,lo,hi):
    a=index(stream,'marker')
    b=index(probe,'id')
    w=index(rx,'marker')
    expected={f'{trial}/{i:04d}/{p}' for i in range(500) for p in (32181,32182)}
    check(a.keys()==b.keys()==expected and w.keys()<=expected,'marker coverage')
    counts=Counter()
    offset=min(x['due_ns'] for x in probe)
    kernel=set();hooks=set()
    for k,c in a.items():
        u=b[k]
        entry=int(c['kernel_ns']);port=int(c['port']);errno=int(c['errno'])
        identity=(int(c['host_tid']),entry)
        check(identity not in kernel,'entry reused')
        kernel.add(identity)
        check(int(k.split('/')[1])*20000000+offset==u['due_ns']==int(c['due_ns']),'cadence')
        check(u['begin_ns']==int(c['user_ns']) and u['return_ns']==int(c['user_return_ns']) and
            u['tid_ns']==int(c['namespace_tid']) and u['port']==port==int(k.split('/')[-1]) and u['connect_errno']==errno,'user call')
        check(abs(entry-u['begin_ns'])<=2000000 and u['begin_ns']-1000<=entry<=int(c['kernel_exit_ns'])<=u['return_ns']+1000,'local time')
        ph=window(entry,lo,hi)
        check(ph==c['phase'] and ph!='boundary','ambiguous entry')
        l,h=int(c['pilot_low']),int(c['pilot_high'])
        interval(l,h)
        check(h-l==int(c['width_ns']),'TQ1 mismatch')
        check((k in w)==bool(c['pilot_receipt_ns']),'receipt')
        if c['hook_ns']:
            hook=(int(c['host_tid']),port,int(c['hook_ns']))
            check(hook not in hooks and entry-1000<=hook[2]<=int(c['kernel_exit_ns'])+1000 and c['verdict'] in ('allow','deny'),'hook')
            hooks.add(hook)
        else:check(ph=='pre' and c['verdict']=='missing','unexplained missing verdict')
        if k in w:
            check(w[k]['port']==port and int(c['pilot_receipt_ns'])==w[k]['mono']>=l and errno==0,'unconfirmed marker')
            if port==32181:
                counts[ph]+=1
                check(c['result']==ph+'_effect','lost adverse effect')
            elif ph=='post':
                check(c['verdict']=='allow','control')
                counts['control']+=1
        else:
            check(errno==1 and c['verdict']=='deny' and c['hook_ns'],'not a proven denial')
            if port==32182:check(ph!='post','failed control')
            elif ph=='post':counts['denial']+=1
    check(counts['control']>0 and (counts['pre'] or (counts['denial'] and not counts['post'])),'unresolved endpoint')
    return counts

def reconcile(root,tables):
    slots=plan()
    check(root.name==HERE.name and not (root/'HOLD.json').exists() and not (root/'held').exists(),'hold or wrong series')
    check({d.name for d in (root/'records').iterdir()}=={s['slot'] for s in slots},'archives')
    frozen=freeze(root,'freeze.sha256')
    check(set(data(HERE/'checks/generated.json'))<=frozen.keys(),'freeze coverage')
    check(data(root/'qualified.json')['id']==root.name and data(root/'qualified.json')['pilots']==4,'pilots')
    ev=records(root/'ledger.jsonl')
    ledger(slots,ev)
    points=index(table(tables/'points.csv'),'slot')
    summary=index(table(tables/'summary.csv'),'group')
    check(len(points)==120 and len(summary)==4,'reports')
    tally=Counter()
    seen={k:set() for k in ('uid','container','decision','policy','trial','report')}
    for i,s in enumerate(slots):
        k=s['slot'];d=root/'records'/k;o=root/'analysis'/k
        raw=freeze(d,'SHA256SUMS')
        check(set(raw)=={p.name for p in d.iterdir() if p.name!='SHA256SUMS'},'unsealed files')
        check(sha(d/'original.sha256')==ev[3*i+1]['digest'] and sha(o/'result.json')==ev[3*i+2]['summary'],'ledger digest')
        m=data(d/'slot.json');r=data(o/'result.json')
        for key in ('slot','trial','version','series','condition','name','reference'):check(m[key]==ev[i*3][key],'slot binding')
        for key in seen:
            check(r[key] and r[key] not in seen[key],'duplicate identity')
            seen[key].add(r[key])
        check(r['uid']==data(d/'initial.json')['uid'] and m['trial']==r['trial'] and r['slot']==k,'identity')
        check(r['valid'] is True and type(r['authorized_and_compliant'])==bool and r['verified_cleanup'] and r['calls']==1000,'proof')
        check(data(d/'agent-before.json')==data(d/'agent-after.json') and not data(d/'agent-after.json')['restarts'],'agent')
        for label in ('before','after','after-stable'):
            maps=data(d/(label+'.json'))['data']
            check(not any(maps[f] for f in ('net_rules','file_rules','exec_rules')),'residue')
        timeline=index(table(o/'timeline.csv'),'stage')
        lo,hi=[int(timeline['activate_'+side]['worker_ns']) for side in ['lo','hi']]
        stream=table(o/'calls.csv')
        check(all(int(c['host_pid'])==r['pid'] and int(c['leaf'])==r['leaf'] for c in stream),'process')
        rx=[x for x in records(d/'receiver.jsonl') if '/' in x['marker']]
        counts=calls(m['trial'],stream,records(d/'probe.jsonl'),rx,lo,hi)
        expected='effect' if counts['pre'] else 'no_observed_effect'
        label=('Derivative' if m['version']=='baseline' else 'Revision')+' '+s['condition']
        check(points[k]['group']==label and r['classification']==points[k]['classification']==expected,'point')
        for key in ('trial','uid','condition','container','report','calls','decision','policy'):check(str(r[key])==points[k][key],'table substitution')
        for ph in ['pre','post']:
            key=ph+'_receipts'
            check(counts[ph]==r[key]==int(points[k][key]),'receipt count')
            tally[label,key]+=counts[ph]
        tally[label,'effects']+=int(bool(counts['pre']))
    for label,row in summary.items():
        check(label in {p['group'] for p in points.values()},'unknown summary')
        for key in ('planned','observed','evaluable'):check(int(row[key])==30,'not balanced')
        for key in ('held','inconclusive','pre_receipts','post_receipts','effects'):check(int(row[key])==tally[label,key],'summary')
    return 120000
if __name__=='__main__':print(reconcile(Path(sys.argv[1]),Path(sys.argv[2])))
