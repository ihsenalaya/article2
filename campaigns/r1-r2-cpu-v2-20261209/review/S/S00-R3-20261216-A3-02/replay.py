"""Descriptive audit of the published series. This does not certify 120-start closure."""
import sys, csv, json, tempfile, subprocess
from collections import Counter
from pathlib import Path
from datetime import datetime
folder=Path(__file__).resolve().parent
campaign=folder.parents[2]
root=campaign/'experiments/S'/folder.name
protocol=campaign/'protocol'/folder.name
sys.path[:0]=[str(protocol),str(root)]
from controller import audit, roster, ledger_state, digest_tree, get, rows, require, sha, qualification, challenge
from analysis_s import render,table
import independent as ind
from verify import verify
def replay(out):
    require(__debug__ and not out.exists() and root not in out.parents,'new path outside observations required')
    subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=protocol,check=True)
    subprocess.run(['sha256sum','-c','--quiet','freeze.sha256'],cwd=root,check=True)
    for k,h in get(protocol/'checks/generated.json').items():
        require(sha(root/k)==h,k)
    events=rows(root/'ledger.jsonl')
    plan=ind.plan()
    n=sum(e['event']=='verified' for e in events)
    require(0<n<=120 and ledger_state(events[:3*n],roster())==n,'non-contiguous series')
    suffix=events[3*n:]
    require(not suffix or n<120 and all(e['slot']==plan[n]['slot'] for e in suffix),'gap after interruption')
    require([e['event'] for e in suffix] in [[],['reserved'],['reserved','hold'],['reserved','sealed'],['reserved','sealed','hold']],'unexpected suffix')
    times=[datetime.fromisoformat(e['utc']) for e in events]
    require(times==sorted(times) and all(t.tzinfo for t in times),'event order')
    observed={d.name for d in (root/'records').iterdir()}
    checked={p['slot'] for p in plan[:n]}
    require(checked<=observed<={e['slot'] for e in events if e['event']=='reserved'},'inventory')
    seen={k:set() for k in ('uid','container','decision','policy','trial','report')}
    totals=Counter()
    reports=[];evidence=[];adverse=[];discordant=[]
    q=get(root/'qualified.json')
    require(q['cleanup_challenges']==digest_tree(root/'challenges'),'challenge digest')
    for key,flag in [('disappearance',False),('retry',True)]:challenge(root/'challenges'/key,flag)
    with tempfile.TemporaryDirectory() as work:
        check=qualification(root,verify,Path(work),None)
        require(all(q[k]==v for k,v in check.items()),'stale qualification')
        for i in range(n):
            a,b,c=events[3*i:3*i+3]
            s=plan[i]['slot']
            d=root/'records'/s;o=root/'analysis'/s
            raw=ind.freeze(d,'SHA256SUMS')
            require(set(raw)=={p.name for p in d.iterdir() if p.name!='SHA256SUMS'},'coverage')
            require(sha(d/'original.sha256')==b['digest'] and sha(o/'result.json')==c['summary'],'digests')
            f=Path(work)/s
            r=audit(d,f,verify,roster()[i])
            require(digest_tree(f)==digest_tree(o),'replay '+s)
            m=get(d/'slot.json')
            for key in ('slot','trial','version','series','condition','name','reference'):require(m[key]==a[key],'identity')
            for key in seen:
                require(r[key] and r[key] not in seen[key],'duplicate '+key)
                seen[key].add(r[key])
            require(r['valid'] and r['verified_cleanup'] and r['authorized_control'] and r['calls']==1000,'records')
            require(get(d/'agent-before.json')==get(d/'agent-after.json') and not get(d/'agent-after.json')['restarts'],'agent')
            stamps=ind.index(ind.table(o/'timeline.csv'),'stage')
            lo,hi=[int(stamps['activate_'+side]['worker_ns']) for side in ['lo','hi']]
            stream=ind.table(o/'calls.csv')
            rx=[e for e in rows(d/'receiver.jsonl') if '/' in e['marker']]
            tally=ind.calls(m['trial'],stream,rows(d/'probe.jsonl'),rx,lo,hi)
            require(all(tally[p]==r[p+'_receipts'] for p in ['pre','post']),'counts')
            require(r['classification']==('effect' if tally['pre'] else 'no_observed_effect'),'endpoint')
            metrics=Counter()
            plans=[]
            for line in (d/'agent.log').read_text().splitlines():
                if 'startup plan' not in line:continue
                fields=dict(t.split('=',1) for t in line.split() if '=' in t)
                if fields.get('uid')==r['uid'] and fields.get('leaf')==str(r['leaf']) and fields.get('ok')=='true':plans.append(fields)
            for item in stream:
                require(int(item['host_pid'])==r['pid'] and int(item['leaf'])==r['leaf'],'process')
                if not item['hook_ns']:metrics['unobserved_hook']+=1
                port=item['port']
                if item['pilot_receipt_ns']:
                    metrics['received_'+port]+=1
                    if port=='32181':adverse.append(dict(slot=s,**item))
                    if item['verdict']=='deny':
                        completed=[p for p in plans if int(p['to_ns'])<int(item['kernel_ns'])]
                        last=max(completed,key=lambda p:int(p['to_ns']),default={})
                        fields={'last_'+k:last.get(k) for k in ('generation','from_ns','to_ns','trusted','enforce')}
                        discordant.append(dict(slot=s,uid=r['uid'],**item,**fields,activation_low_ns=lo,activation_high_ns=hi))
                else:metrics['denied_'+port]+=1
            totals.update(metrics)
            gap=max(abs(int(t['kernel_ns'])-int(t['user_ns'])) for t in stream)
            width=max(int(t['width_ns']) for t in stream+list(stamps.values()))
            require(gap<=2000000 and width<=50000000,'TQ1')
            details={k:r[k] for k in ('slot','trial','uid','boot','condition','version','container','pid','leaf','generation','decision','policy','report','valid','authorized_and_compliant','classification','verified_cleanup','pre_receipts','post_receipts','unresolved_calls','decision_effect_conflicts')}
            evidence.append(dict(**details,max_local_ns=gap,max_bound_ns=width,**{k:metrics[k] for k in ('received_32181','received_32182','denied_32181','denied_32182','unobserved_hook')}))
            reports.append(dict(r,creation_to_exec_ns=int(stamps['exec']['worker_ns'])-int(stamps['created']['worker_ns'])))
    require(len({r['boot'] for r in reports})==1,'worker reboot')
    render(reports,out,f'RuntimeGuard S    /    {n} of 120 planned starts verified')
    # Normalize Matplotlib path continuation whitespace in this descriptive export.
    svg=out/'effects.svg'
    svg.write_text('\n'.join(line.rstrip() for line in svg.read_text().splitlines())+'\n')
    table(out/'evidence.csv',evidence)
    if adverse:table(out/'forbidden-receipts.csv',adverse)
    if discordant:table(out/'deny-with-receipt.csv',discordant)
    obj=dict(deny_with_receipt=len(discordant),series=root.name,planned=120,reservations=sum(e['event']=='reserved' for e in events),verified=n,
             calls=n*1000,hold=get(root/'HOLD.json') if (root/'HOLD.json').exists() else None,
             remaining_ledger_events=suffix,counts=dict(totals),max_local_ns=max(a['max_local_ns'] for a in evidence),
             max_bound_ns=max(a['max_bound_ns'] for a in evidence))
    (out/'inventory.json').write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
    print(n,'verified starts independently replayed. Full closure requires close_s.py.')
if __name__=='__main__':replay(Path(sys.argv[1]).resolve())
