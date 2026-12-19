"""Additional E9 timing checks. Run after replay.py. Only uses sealed archives."""
from collections import defaultdict
from bisect import bisect_left, bisect_right
from contextlib import ExitStack
from pathlib import Path
import argparse, csv, json, statistics, tempfile
import clocks_e9, replay, replay_private_clocks
from replay import check, get

NS = 10**9

class Timeline:
    """Map a worker reading to causal bounds on pilot time. Never interpolate."""
    def __init__(self, packets):
        rows = sorted(tuple(r['t'+str(i)]['monotonic_ns'] for i in range(1,5))
                      for r in packets if r['status']=='observed')
        check(rows and all(a<=d and b<=c for a,b,c,d in rows), 'invalid exchange')
        check(all(l[3]<=r[0] and l[2]<=r[1] for l,r in zip(rows,rows[1:])), 'exchange ordering')
        self.p1, self.w2, self.w3, self.p4 = zip(*rows)

    def span(self, x):
        # Use strict inequalities on the worker to avoid ties at clock resolution.
        l = bisect_left(self.w2, x)
        r = bisect_right(self.w3, x)
        check(l and r<len(self.p4), 'outside clock coverage')
        return (self.p1[l-1], self.p4[r])

    def certain(self, a, b):
        # All local timestamps strictly between these limits are inside [a,b).
        left = bisect_left(self.p1,a)
        right = bisect_left(self.p4,b)
        check(left<len(self.w2) and right, 'unobserved block')
        return self.w2[left], self.w3[right-1]

def journal(folder):
    offsets, marks, schedule = {}, {}, {}
    with (folder/'pilot.jsonl').open('rb') as f:
        for line in f:
            entry=json.loads(line)
            kind=entry['kind']
            if kind=='offset':
                key=(entry['label'],entry['node'])
                check(key not in offsets, 'duplicate clock anchor')
                offsets[key]=(entry['mono_ns'],entry['lo_ns'],entry['hi_ns'])
            elif kind in ('pilot','schedule','end','closed'):
                check(kind not in schedule,'duplicate schedule item')
                schedule[kind]=entry
            elif kind=='policy':
                obj=entry['obj']
                status=obj.get('status',{})
                if status.get('appliedPolicyGeneration')==obj['metadata']['generation']:
                    marks[obj['metadata']['name'],entry['mono_ns']]=status.get('enforcementReadyMonotonicNs')
    return schedule,offsets,marks

def packets(folder, nodes, schedule, offsets, put):
    directory=folder/'clocks'
    inventory={p.name[:-len('-anchors.json')] for p in directory.glob('*-anchors.json')}
    check({'before','ready','during1','after'}<=inventory,'missing phase')
    check(inventory=={'before','ready','after'}|{'during'+str(i+1) for i in range(len(inventory)-3)},'sample gap')
    check(set(offsets)=={(k,n) for k in inventory for n in nodes},'unexpected offset set')
    tools={p.name:replay.digest(p.read_bytes()) for p in clocks_e9.tool_files()}
    boot={}
    exchanges=defaultdict(list)
    pilot_boot=schedule['pilot']['boot']
    start=schedule['schedule']['start_ns']
    finish=schedule['end']['finish']
    for label in sorted(inventory, key=lambda x: offsets[x,nodes[0]][0]):
        source=get(directory/(label+'.json'))
        check(source['tools_sha256']==tools and source['reference']==clocks_e9.PILOT and source['label']==label,'tool/source mismatch')
        summary=replay_private_clocks.summarize(source)
        check(summary==get(directory/(label+'-summary.json')), 'sample replay')
        archived=get(directory/(label+'-anchors.json'))
        check(sorted(archived)==nodes==sorted(r['node'] for r in source['observations']),'anchor roster')
        for obs in source['observations']:
            n=obs['node']
            sample=summary['nodes'][n]
            x=clocks_e9.anchor(obs,sample)
            check(x==archived[n],'anchor replay')
            check(pilot_boot==x['pilot_boot_id'] and x['worker_boot_id']==boot.setdefault(n,x['worker_boot_id']),'clock boot')
            t,lo,hi=offsets[label,n]
            check((t,lo,hi)==(x['pilot_mono_ns'],x['lower_ns'],x['upper_ns']),'anchor journal')
            if label=='ready':
                check(hi-lo<=50_000_000 and t<start,'arming budget')
            if label=='before':check(t<schedule['pilot']['mono_ns'],'initial check')
            if label=='after':check(t>finish,'final check')
            exchanges[n].extend(obs['samples'])
            put('anchors',node=n,label=label,at_ns=t,relative_ns=t-start,
                phase=('pre' if t<start else 'load' if t<finish else 'post'),
                requested=sample['requested_exchanges'],observed=sample['observed_exchanges'],
                usable=sample['monotonic_ns']['usable_exchanges'],lo_ns=lo,hi_ns=hi,width_ns=hi-lo,
                realtime_lo_ns=sample['realtime_ns']['lower'],realtime_hi_ns=sample['realtime_ns']['upper'],
                pilot_interval_difference_ns=sample['max_observed_client_clock_interval_difference_ns'],
                worker_interval_difference_ns=sample['max_observed_responder_clock_interval_difference_ns'])
    return boot,{n:Timeline(rows) for n,rows in exchanges.items()}

def interval(begin, receipt, mark, axis):
    if not receipt:return {'activation_status':'no_matching_receipt'}
    if not mark:return {'activation_status':'no_worker_timestamp','low_ns':0,'high_ns':receipt-begin}
    lo,hi=axis.span(mark)
    a,b=max(lo,begin),min(hi,receipt)
    check(a<=b,'activation timestamp and remote observation disagree')
    return dict(activation_status='observed',low_ns=a-begin,high_ns=b-begin)

def audit(folder,s,put):
    schedule,offsets,marks=journal(folder)
    nodes=sorted(set(s['names'].values()))
    start=schedule['schedule']['start_ns']
    end=schedule['end']['finish']
    check(end-start==s['duration_s']*NS and schedule['end']['mono_ns']>=end,'window')
    boot,axes=packets(folder,nodes,schedule,offsets,put)
    a,b=start,end
    for n in nodes:
        plan=get(folder/(n[-1]+'-plan.json'))
        t,l,h=offsets['ready',n]
        worker_start=plan['start_ns']
        check(worker_start==start+(l+h)//2,'arming offset')
        start_lo,start_hi=axes[n].span(worker_start)
        end_lo,end_hi=axes[n].span(worker_start+end-start)
        a,b=max(a,start_hi),min(b,end_lo)
        put('windows',node=n,pilot_start_ns=start,pilot_end_ns=end,worker_start_ns=worker_start,
            worker_end_ns=worker_start+end-start,start_low_ns=start_lo,start_high_ns=start_hi,
            end_low_ns=end_lo,end_high_ns=end_hi)
    check(a<b,'no confirmed overlap')
    reports=set()
    lag=[]
    updated=late=unconfirmed=published=missing_mark=0
    with (folder/'events.csv').open() as f:
        for r in csv.DictReader(f):
            begin=int(r['at_ns'])
            if r['event']=='report':
                if a<=begin<b and r['signature_verified']=='1':reports.add(r['uid'])
                continue
            receipt=int(r['active_receipt_ns']) if r['active_receipt_ns'] else None
            node=r['node']
            mark=marks.get((r['name'],receipt))
            iv=interval(begin,receipt,mark,axes[node])
            if receipt and not mark:missing_mark+=1
            due=None
            signed=int(r['first_signed_receipt_ns']) if r['first_signed_receipt_ns'] else None
            if r['event']=='update':
                idx=(int(r['version'])-2)*s['pods']+list(s['names']).index(r['name'])
                due=start+int(idx*NS/s['updates'])
                lag.append(begin-due)
                if not receipt:unconfirmed+=1
                elif receipt>=end:late+=1
                else:updated+=1
                published+=int(signed is not None)
            put('requests',node=node,uid=r['uid'],event=r['event'],version=r['version'],due_ns=due,
                begin_ns=begin,lateness_ns=begin-due if due else None,ack_ns=r['ack_ns'],
                observed_policy=r['policy_observed'],worker_mark_ns=mark,receipt_ns=receipt,
                confirmed_by_end=int(receipt is not None and receipt<end),signed_receipt_ns=signed,
                observed_until_ns=schedule['end']['mono_ns'],activation_status=iv['activation_status'],
                activation_low_ns=iv.get('low_ns'),activation_high_ns=iv.get('high_ns'),
                publication_low_ns=0 if signed else None,publication_high_ns=signed-begin if signed else None)
    check(len(lag)==round(s['duration_s']*s['updates']), 'update roster')
    with (folder/'uid.csv').open() as f:uids={r['name']:r for r in csv.DictReader(f)}
    seen=set()
    active=with_report=0
    for n in nodes:
        data=get(folder/(n[-1]+'-load.json'))
        check(boot[n]==data['boot_id'],'generator boot')
        left,right=axes[n].certain(a,b)
        for name,p in data['pods'].items():
            uid=p['uid']
            u=uids[name]
            check(uid==u['uid'] and n==u['node']==s['names'][name] and uid not in seen,'generator identity')
            seen.add(uid)
            sure=[r for r in p['seconds'] if 0<=r['second']<s['duration_s'] and r['attempted']
                  and left<min(r['start_ns'],r['first_ns']) and max(r['end_ns'],r['last_return_ns'])<right]
            successes=sum(r['attempted']-r['failed'] for r in sure)
            eligible=all(u[k]=='1' for k in ('stable','ready','policy_at_start')) and successes>0
            active+=int(eligible)
            with_report+=int(eligible and uid in reports)
            put('overlap_uid',node=n,uid=uid,whole_seconds=len(sure),successful_ops=successes,
                any_success_active=int(eligible),signed_in_overlap=int(uid in reports),
                active_and_signed=int(eligible and uid in reports))
    check(len(seen)==s['pods'],'missing generator')
    put('overlap',pods=len(seen),pilot_start_ns=start,pilot_end_ns=end,overlap_from_ns=a,overlap_to_ns=b,
        guaranteed_seconds=(b-a)/NS,any_success_active=active,active_and_signed=with_report,
        updates=len(lag),updates_by_end=updated,updates_late=late,updates_unconfirmed=unconfirmed,
        updates_with_signed_receipt=published,missing_activation_marks=missing_mark,
        median_lateness_ns=statistics.median(lag) if lag else None,max_lateness_ns=max(lag,default=None))

def analyze(root,dest):
    dest.mkdir(parents=True,exist_ok=False)
    tables={}
    count=0
    with ExitStack() as stack:
        def put(table,**row):
            row=dict(slot=s['slot'],attempt=s['attempt'],**row)
            if table not in tables:
                stream=stack.enter_context((dest/(table+'.csv')).open('x',encoding='utf8',newline=''))
                tables[table]=csv.DictWriter(stream,fieldnames=row.keys(),lineterminator='\n')
                tables[table].writeheader()
            tables[table].writerow(row)
        for f in sorted((root/'sessions').glob('*/slot-*/result.json')):
            if get(f)['status']!='ok':continue
            with tempfile.TemporaryDirectory() as work:
                tmp=Path(work)
                replay.export(f.parent,tmp)
                s=get(tmp/'slot.json')
                check(s['attempt']==f.parent.name,'bad attempt')
                audit(tmp,s,put)
                count+=1
    print(count,'verified timing records')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('dest',type=Path)
    args=parser.parse_args()
    analyze(args.root,args.dest)
