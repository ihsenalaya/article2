"""Independent R4-H census for consecutive, fully qualified four-Pod blocks. Never launches or reserves."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
import prerequisites
from evidence import (C, AGENTS, CELLS, REFERENCES, check, controls, data, inspect, rows, sha, signature_reader, table, verify_hashes)

BASE='S00-R4-20261216-H'
HISTORY='S00-R3-20261216-A3-02'
INTERRUPTED='S00-R4-20261216-B'
PLAN_HASH='88f4916f87ed6f6fd14e496a640efaa732c6a1b705d57d5e20e52dc7daeffa48'
EXPERIMENTS=C/'experiments/S'
PRIORITY=('uid','trial','decision','policy','container')
NON_EVALUABLE_LIMIT=8
ROLES={'runtimeguard-'+k for k in ('pilot','control-plane','worker-a')}
NODE='runtimeguard-worker-a'


def segment_name(n):
    check(type(n) is int and 1<=n<=30,'segment number')
    return BASE if n==1 else f'{BASE}-B{n:02d}'


def load_plan():
    p=C/'protocol'/BASE/'slots.csv'
    check(sha(p)==PLAN_HASH,'changed R4 matrix')
    roster=table(p)
    check(len(roster)==120,'roster length')
    for n,item in enumerate(roster,1):
        block=1+(n-1)//4
        check(item['slot']==f'SR4-{n:03d}' and int(item['block'])==block,'non-canonical position')
        s2=item['condition']=='S2'
        check((item['launcher'],item['launcher_poll_ms'])==(('1','100') if s2 else ('0','NA')),'launcher')
        check((item['mode'],item['probe_period_ms'],item['delay_ms'],item['concurrency'])==('enforce','20','0','1'),'timing')
        if n%4==0:
            check(sorted((z['version'],z['condition']) for z in roster[n-4:n])==CELLS,'block balance')
    return roster


def clock(stamp):
    now=datetime.fromisoformat(stamp.replace('Z','+00:00'))
    check(now.tzinfo is not None,'UTC offset absent')
    return now.timestamp()


def ledger(events,plan,name,first,last=30):
    """No prefix selection. Reject a partial block even if earlier blocks passed."""
    check(bool(events) and len(events)%12==0,'open block or reservation')
    n=len(events)//3
    index=(first-1)*4
    check(0<=index and index+n<=4*last<=len(plan),'past block bounds')
    prior=0
    identities=set()
    groups=[]
    for i in range(n):
        pos=plan[index+i]
        event=events[i*3:i*3+3]
        a,b,c=event
        check([e['event'] for e in event]==['reserved','sealed','verified'],'missing event or hold')
        for e in event:
            ts=clock(e['utc'])
            check(ts>=prior and e['slot']==pos['slot'],'timeline or slot')
            prior=ts
        check(a['series']==b['series']==name and a['version']==pos['version'] and a['condition']==pos['condition'],'series or arm')
        for k in ('slot','trial','name','condition','version','reference'):
            check(a[k]==b[k],'sealed reservation mismatch')
        check(a['trial'] and a['trial'] not in identities and a['reference']==REFERENCES[a['version']],'repeated trial or wrong reference')
        identities.add(a['trial'])
        groups.append(event)
    return groups


def boundary(stop,name,last,digest,verified_utc):
    check(last<30 and stop['series']==name and stop['last_verified_slot']==f'SR4-{last*4:03d}' and
          stop['last_verified_block']==last and stop['ledger_sha256']==digest and stop['reason'].strip() and
          clock(stop['utc'])>=clock(verified_utc),'unsealed boundary')


def assert_release(root,last_time):
    roles=data(root/'status.json')
    power=data(root/'power.json')
    check(all(roles['states'][k]==['PowerState/deallocated'] for k in ROLES|{'runtimeguard-worker-b'}),'unconfirmed deallocation')
    check(len(power)==3 and {p['vm'] for p in power}==ROLES and
          all(p['state']==['PowerState/deallocated'] and last_time<=clock(p['utc'])<=clock(roles['utc']) for p in power),'power timeline')
    restore=data(root/'restored.json');post=data(root/'restore-check.json')
    check(restore['runtimeclass_removed'] and restore['config']['initial']==restore['config']['config'] and
          post['runtime']=='active' and not post['runtimeclass'],'runtime restoration')
    check(not any(post['clean']['data'][k] for k in ('net_rules','exec_rules','file_rules')),'restoration maps')
    return clock(roles['utc'])


def assert_protocol(root,protocol,desc):
    check(not any((root/s).exists() for s in ('HOLD.json','held','held-facts')),'unresolved hold')
    check(not root.is_symlink() and not protocol.is_symlink(),'redirected segment')
    check(data(protocol/'segment.json')==data(root/'segment.json')==desc,'segment descriptor')
    manifest=data(protocol/'manifest.json')
    check(manifest['id']==root.name and manifest['slots_sha256']==sha(protocol/'slots.csv')==PLAN_HASH,'wrong protocol')
    design=manifest['design']
    frozen={'mode':'enforce','clock':'CLOCK_MONOTONIC','attempts_per_port':500,'allowed_port':32182,
            'forbidden_port':32181,'period_ns':20_000_000,'local_budget_ns':2_000_000,'cross_host_budget_ns':50_000_000,
            'launcher_poll_ms':100,'launcher_hold_s':0}
    check(all(design[k]==v for k,v in frozen.items()),'incompatible design')
    verify_hashes(protocol)
    leaf=data(root/'leaf.json')
    images=data(root/'images.json')
    images['baseline-agent']=leaf['digest']
    check(images==manifest['images'] and leaf['name']==REFERENCES['baseline'] and
          all(images[v+'-agent'].endswith('@sha256:'+h) for v,h in AGENTS.items()),'incompatible images')
    check(manifest['historical_reuse']==0 and design['formal_slots']==120,'historical reuse')
    initial=data(C/'protocol'/BASE/'manifest.json')
    check(manifest['images']==initial['images'] and all(design[k]==initial['design'][k] for k in
          ('launcher_timeout_s','agent_poll_ms','evidence_interval_ms','hook_timeout_s')),'incompatible segment')
    frozen_files=verify_hashes(root,'freeze.sha256')
    check({'segment.json','reservation.json','qualified.json','enrolled.json','keys.json','images.json','leaf.json'}<=frozen_files,
          'freeze coverage')
    for k,h in data(protocol/'checks/generated.json').items():
        check(k in frozen_files and sha(root/k)==h,'generated file drift')


class Registry:
    """Bind segments and identities. A worker boot cannot change inside a segment."""
    def __init__(self):
        self.items=[]
        self.prerequisites=[]
        self.segments=[]
        self.leases=set()
        self.boots=set()
        self.seen=defaultdict(set)
        self.closed_at=0

    def unique(self,key,value):
        check(value and value not in self.seen[key],'duplicate or prior '+key)
        self.seen[key].add(value)

    def exclude_predecessor(self):
        path=C/'review/S'/HISTORY/'tables/evidence.csv'
        check(sha(path)=='434b7b6ca1af8d7655c42a153128c0a7a384b53c981bce488e1f09cf60c6e3f9','predecessor index')
        for z in table(path):
            for k in PRIORITY:self.unique(k,z[k])
            self.boots.add(z['boot'])
        # Qualification B reserved a pilot but never reached Pod creation.
        path=EXPERIMENTS/INTERRUPTED/'pilots.jsonl'
        check(sha(path)=='51bde66256a3a86be12aae9eb3adefa468c78967002aa513b7635c3cce38a6fd','B exclusion index')
        reserved,=rows(path)
        check(reserved['series']==INTERRUPTED and reserved['slot']=='pilot-01' and
              reserved['event']=='reserved','B pilot history')
        self.unique('trial',reserved['trial'])

    def descriptor(self):
        n=len(self.segments)+1
        check(len(self.items)%4==0 and len(self.items)<120,'continuation forbidden')
        previous=self.segments[-1] if self.segments else {}
        if previous:check(previous['closed_boundary'],'uncertified segment stop')
        return dict(series=segment_name(n),sequence=n,first_block=len(self.items)//4+1,last_block=30,
                    previous_series=previous.get('series'),previous_ledger_sha256=previous.get('ledger_sha256'))

    def bind(self,item,boot):
        check(item['boot']==boot and boot,'intra-segment reboot')
        for k in PRIORITY:self.unique(k,item[k])
        # API resource versions are scoped to a boot here, unlike content hashes and UIDs.
        self.unique('report',(boot,item['report']))

    def append(self,plan,desc,observed,boot,lease,digest,closed_boundary):
        check(desc==self.descriptor(),'skipped, repeated or mislinked segment')
        check(boot and boot not in self.boots and lease and lease not in self.leases,'reused boot or reservation')
        start=len(self.items)
        check(observed and len(observed)%4==0 and start+len(observed)<=120,'open segment')
        for i,item in enumerate(observed,start):
            row=plan[i]
            check(item['series']==desc['series'] and all(row[k]==item[k] for k in ('slot','version','condition')),'wrong roster')
            if item['classification']=='non_evaluable':
                check(item['calls']==1000 and item['valid'] is False and item['verified_cleanup'] is True and
                      item['pre'] is None,'incomplete non-evaluable record')
            else:
                check(item['pre']+item['post']+item['denied']==500 and
                      item['witness']+item['witness_denied']==500 and item['witness']>0 and
                      item['classification']==('effect' if item['pre'] else 'no_observed_effect'),'inconsistent effect')
                check(item['calls']==1000 and item['valid'] is True and item['verified_cleanup'] is True and
                      item['classification'] in ('effect','no_observed_effect'),'incomplete observation')
            self.bind(item,boot)
            self.items.append(dict(block=int(row['block']),**item))
        self.boots.add(boot);self.leases.add(lease)
        self.segments.append(dict(series=desc['series'],first_block=desc['first_block'],last_observed_block=len(self.items)//4,
                                  boot=boot,ledger_sha256=digest,closed_boundary=closed_boundary))

    def read(self,plan,root,require_closed=False):
        desc=self.descriptor()
        check(root.name==desc['series'],'nonsequential segment or historical input')
        protocol=C/'protocol'/root.name
        assert_protocol(root,protocol,desc)
        bootinfo=data(root/'enrolled.json')['worker']
        boot=bootinfo['boot']
        check(bootinfo['kernel']=='6.8.0-1064-azure' and bootinfo['ntp']=='yes' and bootinfo['fs']=='cgroup2fs','worker environment')
        lease=data(root/'reservation.json')
        origin=lease['clock_origin']['utc_ns']
        deadline=min(lease['absolute_deadline_ns'],origin+lease['approved_seconds']*10**9)/10**9
        check(origin//10**9==lease['epoch'] and origin/10**9>=self.closed_at,'overlapping reservation')
        check(lease['id']==root.name and set(lease['roles'])==ROLES and
              lease['epoch']==data(root/'qualified.json')['epoch'],'lease identity or overlap')
        path=root/'ledger.jsonl'
        digest_before=sha(path)
        events=rows(path)
        groups=ledger(events,plan,root.name,desc['first_block'])
        reserved={group[0]['slot'] for group in groups}
        check(reserved=={p.name for p in (root/'records').iterdir()},'orphan records')
        check(reserved=={p.name for p in (root/'analysis').iterdir() if not p.name.startswith('pilot-')},'analysis inventory')
        first=clock(events[0]['utc'])
        last=clock(events[-1]['utc'])
        check(origin/10**9<=first<=last<deadline,'reservation chronology')
        check(all(clock(g[0]['utc'])<deadline-1800 for g in groups),'reservation in release buffer')
        count=(desc['first_block']-1)+len(groups)//4
        stop=root/'segment-stop.json'
        if stop.exists():
            boundary(data(stop),root.name,count,digest_before,events[-1]['utc'])
        if require_closed or stop.exists():
            files=verify_hashes(root)
            check({'ledger.jsonl','freeze.sha256','qualified.json','reservation.json','restored.json',
                   'power.json','restore-check.json','status.json'}<=files,'unsealed segment')
            if stop.exists():check('segment-stop.json' in files,'unsealed stop')
            self.closed_at=assert_release(root,last)
            check(self.closed_at<=deadline,'release outside reservation')
        valid=signature_reader()
        for uid in controls(root,boot):self.unique('uid',uid)
        prerequisites.qualify(self,root)
        pilots=rows(root/'pilots.jsonl')
        stamps=[clock(p['utc']) for p in pilots]
        check(len(pilots)==8 and stamps==sorted(stamps) and origin/10**9<=stamps[0]<=stamps[-1]<=first,'pilot count or order')
        cells=[]
        for i in range(4):
            pair=pilots[2*i:2*i+2]
            check([p['event'] for p in pair]==['reserved','sealed'] and all(p['series']==root.name and p['slot']==f'pilot-{i+1:02d}' for p in pair),'pilot identity')
            pilot=inspect(root,pair,boot,valid,pilot=True)
            prerequisites.audit(self,root,'calibration',pilot['slot'],pilot['condition']=='S2')
            self.bind(pilot,boot)
            cells.append((pilot['version'],pilot['condition']))
        check(sorted(cells)==CELLS,'pilot matrix')
        observed=[inspect(root,g,boot,valid) for g in groups]
        for trial in observed:
            prerequisites.audit(self,root,'records',trial['slot'],trial['condition']=='S2')
        check(sha(path)==digest_before and not (root/'HOLD.json').exists(),'changed during inspection')
        self.append(plan,desc,observed,boot,lease['reservation_id'],digest_before,stop.is_file())


def completed(registry):
    check(len(registry.items)==120 and sum(a['calls'] for a in registry.items)==120000,'incomplete matrix')
    check(Counter((a['version'],a['condition']) for a in registry.items)==Counter({c:30 for c in CELLS}),'incomplete cell')
    check(len(registry.segments)>=1 and not registry.segments[-1]['closed_boundary'],'incomplete chain')
    check(sum(a['classification']=='non_evaluable' for a in registry.items)<=NON_EVALUABLE_LIMIT,'systematic non-evaluable trials')
    for b in range(30):
        four=registry.items[b*4:b*4+4]
        check(len({v['boot'] for v in four})==1 and sorted((v['version'],v['condition']) for v in four)==CELLS,'broken block')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',type=Path,required=True,help='new output directory')
    parser.add_argument('--complete',action='store_true',help='require 30 full blocks and all release evidence')
    parser.add_argument('--segment',action='append',default=[],help='optional complete ordered list of archived R4-H segment names')
    args=parser.parse_args()
    plan=load_plan()
    found=sorted(p.name for p in EXPERIMENTS.iterdir() if re.fullmatch(re.escape(BASE)+r'(?:-B\d{2})?',p.name)
                 and any((p/f).exists() for f in ('ledger.jsonl','records','HOLD.json','held','held-facts')))
    names=args.segment or found
    check(names==found and names,'specify all available R4-H segments in order')
    registry=Registry()
    registry.exclude_predecessor()
    for i,name in enumerate(names):
        registry.read(plan,EXPERIMENTS/name,args.complete or i<len(names)-1)
    if args.complete:completed(registry)
    check(not args.out.exists() and not args.out.resolve().is_relative_to(EXPERIMENTS.resolve()),'fresh output only')
    from paired import export
    export(args.out,registry,args.complete)
    print(len(registry.items),'R4-H starts,',len(registry.items)*1000,'calls,',len(registry.segments),'segments, complete check',args.complete)


if __name__=='__main__':main()
