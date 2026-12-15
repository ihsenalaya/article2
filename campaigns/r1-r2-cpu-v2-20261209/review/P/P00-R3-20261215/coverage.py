"""Supplementary inventory. Never modifies the frozen outputs or infers measurements."""
import csv,json,sys
from pathlib import Path
src=Path(sys.argv[1]).resolve()
out=Path(sys.argv[2]).resolve()
out.mkdir(parents=True,exist_ok=True)
def load(p):
    return json.loads(p.read_bytes())
def rows(p):
    with p.open() as f:return list(csv.DictReader(f))
def write(p,data):
    with p.open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(data[0]),lineterminator='\n')
        writer.writeheader()
        writer.writerows(data)
def reason(p,k,r):
    if k=='foreign_ids' and r['clean']=='True':return 'empty set'
    if k=='failed' and r['valid']=='True':return 'no failed checks'
    if k=='width_ns' and p.name=='exceptions.csv' and r['category']!='clock':return 'non-timing annotation'
    if k=='exec_errno' and r['case']!='rule':return 'exec outside scenario'
    if k in ('after_all','worker_order_margin_ns') and trials[r['slot']]['case']=='hash' and trials[r['slot']]['invalidations']=='0':
        return 'no invalidation in hash case'
    return 'unresolved'
trials={r['slot']:r for r in rows(src/'analysis/trials.csv')}
cells=[]
for folder in ['analysis','verification']:
    for p in sorted((src/folder).glob('*.csv')):
        for line,r in enumerate(rows(p),2):
            for k,v in r.items():
                if not v:cells.append(dict(file=str(p.relative_to(src)),line=line,slot=r.get('slot','aggregate'),
                                         column=k,meaning=reason(p,k,r)))
write(out/'empty-cells.csv',cells)
receipts={r['slot']:r for r in rows(src/'decision-checks.csv')}
coverage=[]
for tag,r in trials.items():
    d=src/'records'/tag
    expected=[k+'-'+phase+'.json' for phase in ('before','after') for k in ('pod','D','P','T','maps')]
    expected+=['agent.log','anchors.jsonl','api.jsonl','client.jsonl','receiver.jsonl','policy.jsonl','evidence.jsonl',
               'verdicts.jsonl','issuer.json','public.hex','control-before.json','control-after.json','control-flush.json',
               'mutation.json','end.json','setup.json','complete.json','slot.json']
    stored={x.split('  ',1)[1] for x in (d/'SHA256SUMS').read_text().splitlines()}
    absent=sorted(set(expected)-stored)
    assert not absent,(tag,absent)
    events=[e for e in rows(src/'analysis/events.csv') if e['slot']==tag]
    reports=[e for e in rows(src/'analysis/reports.csv') if e['slot']==tag]
    assert len(events)==7+int(r['case']=='rule')+int(r['setup_denials'])+int(r['invalidations'])
    assert len(reports)==int(r['signed']) and all(x['signature']=='True' for x in reports)
    assert receipts[tag]['token_sha256']==load(d/'issuer.json')['token_sha256']
    client=[json.loads(line)['label'] for line in (d/'client.jsonl').read_text().splitlines()]
    assert ('exec' in client)==(r['case']=='rule')
    assert all((src/'between'/(tag+'-'+phase+'.json')).is_file() for phase in ('before','after'))
    assert len((d/'verdicts.jsonl').read_bytes().splitlines())==2
    coverage.append(dict(slot=tag,case=r['case'],required_files=len(expected),missing_files=len(absent),
                decisions=receipts[tag]['Ed25519'],reports_signed=len(reports),live_verdicts=2,
                boundary_snapshots=2,events=len(events),width_le_50ms=sum(e['usable_50ms']=='True' for e in events),
                clock_samples=r['samples'],clock_requests=r['requested'],tcp_errno=r['client_errno'],
                received=r['received'],exec_errno=r['exec_errno'] if r['case']=='rule' else 'not applicable',
                invalidations=r['invalidations'],after_all=r['after_all'] or ('not applicable' if r['case']=='hash' else 'unresolved'),
                unknown_cells=sum(c['slot']==tag and c['meaning']=='unresolved' for c in cells),
                clean=r['clean'],matches=r['matches']))
write(out/'coverage.csv',coverage)
print(len(coverage),'trials,',len(cells),'empty cells classified,',sum(c['meaning']=='unresolved' for c in cells),'unresolved')
