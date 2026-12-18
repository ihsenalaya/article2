"""Replay dedicated D2 control Pods. The archived live verifier is required.
No direct inference or key release is performed by this reader.
"""
import argparse,hashlib,json,re
from pathlib import Path
def need(test,msg):
    if not test:raise ValueError(msg)
def get(f):
    need(f.is_file() and not f.is_symlink(),"missing evidence "+f.name)
    return json.loads(f.read_bytes())
def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()
def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()
def pod(root,w,arm,label):
    pin=get(root/'archive-opened-identity')
    need(get(w/'map-pins')==pin,'agent or table change')
    ob=get(w/'observation')
    uid,leaf=ob['UID'],int(ob['Cgroup'])
    need(ob['Boot']==pin['boot'] and ob['RestartCount']==0 and ob['RuntimeClass']=='nvidia'
         and get(w/'pod-record')['uid']==uid and get(w/'last.json')==ob,'identity')
    need(sha(w/'before.json')==sha(w/'after.json'),'kernel configuration change')
    p=get(w/'active')
    need(p['spec']['enforcementMode']=='enforce' and p['status']['appliedCgroupIDs']==[str(leaf)]
         and p['status']['appliedPolicyGeneration']==p['metadata']['generation']
         and p['spec']['binding']['podUID']==uid,'active policy')
    actual=get(w/'result.json')
    events=[]
    for line in (w/'agent').read_text().splitlines():
        m=re.fullmatch(r'H0_DEVICE (\d+) (\d+) (\d+) (\d+) (\d+) (\d+) /dev/nvidia0',line)
        if not m:continue
        row=list(map(int,m.groups()))
        t,c,pid,tid,mode,decision=row
        if actual['begin']<=t<=actual['end'] and c==leaf and ob['PID']==pid==tid:
            events.append(row)
    need(len(events)==1 and events==get(w/'events'),'missing or ambiguous attribution')
    event=events[0]
    allow=arm=='grant'
    opened=actual['fd']>=0
    need(actual['major']==195 and actual['minor']==0 and event[4]==1,'target')
    frames=[]
    tail,=[x['status'] for x in get(w/'tail')['items'] if x['status'].get('podUID')==uid]
    arch=w/'archive'/uid
    count=tail['evidenceSequence']
    need(count==len(list(arch.glob('*.published.json')))==len(list(arch.glob('*.verified'))),'sequence length')
    for seq in range(1,count+1):
        f=arch/('%020d.published.json'%seq)
        s=get(f)['status']
        v=get(arch/('%020d.verified'%seq))
        need(v['raw']==sha(f) and v['valid'] is True and s['evidenceSequence']==seq and
             s['podUID']==uid and int(s['cgroupID'])==leaf and s['evidenceMode']=='real'
             and not s.get('lossUnknown') and not s.get('eventsDroppedSinceLastEvidence'),'invalid report')
        frames.append(v['raw'])
    need(s==tail,'terminal record')
    verdicts=[]
    for key in ('pre','post'):
        tip=get(w/(key+'-T.json'))['status']
        v=get(w/(key+'-T-verdict'))
        need(tip==get(arch/('%020d.published.json'%tip['evidenceSequence']))['status'] and
             v['valid'] is True and tip['authorizationState']=='authorized','boundary')
        verdicts.append(dict(phase=key,sequence=tip['evidenceSequence'],valid=v['valid'],
                authorized_and_compliant=v['authorized_and_compliant'],conformance=tip['conformance']))
    need(verdicts[0]['authorized_and_compliant'] and verdicts[0]['sequence']<verdicts[1]['sequence'],'initial authorization')
    cleanup=[]
    for n in range(2):
        tab=get(w/('removed-0%d.json'%n))
        need(set(tab)=={'file_rules','net_rules','exec_rules','cgroup_configs'},'incomplete retirement')
        cleanup.append(all(v==[] for v in tab.values()))
    match=(opened==allow and actual["errno"]==int(not allow) and event[5]==int(not allow)
           and verdicts[-1]['authorized_and_compliant']==allow and verdicts[-1]['conformance']==('conform'if allow else 'violation'))
    return dict(slot=label,arm=arm,pod_uid_sha256=digest(uid),boot_sha256=digest(pin['boot']),
        image_sha256=digest(ob['ImageID']),gpu_sha256=digest(ob['GPU']),agent_and_tables_sha256=sha(w/'map-pins'),
        decision_sha256=sha(w/'token'),policy_sha256=sha(w/'active'),observations_sha256=sha(w/'observation'),
        generation=p['status']['appliedPolicyGeneration'],configuration_sha256=sha(w/'before.json'),
        path='/dev/nvidia0',application_cgroup=leaf,event=dict(ns=event[0],pid=event[2],tid=event[3],mode=event[4],decision=event[5]),
        open=dict(opened=opened,errno=actual['errno'],begin=actual['begin'],end=actual['end']),
        published_sha256=frames,reports_verified=count,boundaries=verdicts,terminal=tail['authorizationState'],
        cleanup=cleanup,matched_expected_effect=match)
def export(root,pairs):
    items=[]
    if not pairs:
        for arm in ('grant','withhold'):
            w,=root.glob(arm+'-*')
            need(get(root/('step-'+arm+'.rc'))==0,'unclosed control')
            items.append(pod(root,w,arm,'D2-control-'+arm))
    else:
        area=root/'gpu-controls'
        freeze=get(area/'freeze')
        slots=freeze['slots']
        need(freeze['series']=='D2' and sha(area/'probe.py')==freeze['probe'],'wrong probe')
        need(get(root/'design.json')==get(Path(__file__).resolve().parents[1]/'E10-live-20261218-D1/plan/frozen.json'),'design')
        need([v for v in get(root/'design.json')['slots'] if v.get('family')=='device']==slots,'slot schedule')
        need(len(slots)==20 and len(set(t['slot']for t in slots))==20,'schedule')
        for s in slots[:2*pairs]:
            n=s['slot'].replace('D1-F-','D2-F-')
            need(re.fullmatch(r'D2-F-gpu_(allow|deny)-(0[1-9]|10)',n) and get(area/(n+'.rc'))==0,'slot')
            arm='grant' if s['case']=='gpu_allow' else 'withhold'
            need(get(area/(n+'.reserved'))['arm']==arm and get(area/(n+'.verified'))['slot']==n,'reservation')
            ready=get(area/(n+'.verified'))
            reserved=get(area/(n+'.reserved'))
            need(reserved['utc_ns']<ready['utc_ns'] and reserved['slot']==n and
                 reserved['reservation']==freeze['reservation'],'order and scope')
            item=pod(root,area/n,arm,n)
            need(item['pod_uid_sha256']==digest(ready['uid']) and item['reports_verified']==ready['reports']
                 and ready['event']==get(area/n/'events'),'receipt')
            items.append(item)
    need(len({x['pod_uid_sha256'] for x in items})==len(items),'reused pod')
    for k in ('image_sha256','gpu_sha256','agent_and_tables_sha256','boot_sha256'):
        need(len({x[k] for x in items})==1,'drift '+k)
    return dict(schema="E10-D2-open/v1",scope="isolated targeted open only",model_executed=False,
                qualification_only=not pairs,distinct_pods=len(items),controls=items)
if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('private_root',type=Path)
    cli.add_argument('--pairs',type=int,default=0,choices=range(11))
    args=cli.parse_args()
    print(json.dumps(export(args.private_root,args.pairs),sort_keys=True,indent=2))
