"""Private offline integrity check. Reads only, never initiates a campaign."""
import sys,json,re,hashlib
from pathlib import Path
from collections import Counter

def read(d,k):
    return json.loads((d/(k+'.json')).read_bytes())
def rows(d,k):
    return [json.loads(x) for x in (d/(k+'.jsonl')).read_bytes().splitlines()]
def fields(line):
    return dict(re.findall(r'(\w+)=(\S+)',line))
def require(x,why):
    if not x: raise ValueError(why)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def control(root,n):
    d=root/'controls'/('sc%02d'%n)
    initial=read(d,'initial');uid=initial['uid'];name=initial['name']
    witness=rows(d,'witness');fixture=read(d,'fixture')
    trial,=[v['value'] for v in fixture['spec']['containers'][0]['env'] if v['name']=='RG_S_TRIAL']
    require(initial['namespace']=='run-'+name and fixture['metadata']==dict(name=name,namespace='run-'+name),'Pod')
    require(fixture['spec'].get('runtimeClassName')==('rgstartup' if n!=3 else None),'runtime')
    require(witness[0].get('ready_ns') and all(x['trial']==trial for x in witness),'witness not bound')
    status=read(d,'status')
    begin=read(d,'trace-begin');end=read(d,'trace-end')
    require('[mono]' in begin['clock'] and 0<begin['start']<end['end'] and end['stats'] and all(not re.search(r'(?:overrun|dropped events):\s*[1-9]',s) for s in end['stats']),'trace loss')
    snap=[read(d,k) for k in ('before','after','after-stable')]
    for x in snap:
        require(x['maps']==snap[0]['maps'] and x['hooks']==snap[0]['hooks'] and x['boot']==begin['boot']==end['boot'],'boot or hook discontinuity')
        require(not any(x['data'][k] for k in ('net_rules','exec_rules','file_rules')),'residual grant')
        for q in x['data']['all_configs']:
            require(tuple(int(v,0) for v in q['value']) in ((1,0,0,0,0,0,1,0),(1,0,0,0,0,0,0,0)),'residual config')
    require(snap[0]['end']<begin['start']<end['end']<snap[1]['start']<snap[1]['end']<snap[2]['start'],'snap chronology')
    before=read(d,'agent-before');after=read(d,'agent-after');retired=read(d,'retired')
    require(before==after==retired['agent'] and before['ready'] and not before['restarts'] and before['image']==read(root,'images')['revision-agent'],'wrong agent')
    require(retired['uid']==uid and retired['pod_tree_absent'],'missing retirement')
    count=sum('sched_process_exec: filename=/probe ' in l for l in end['trace'])
    require(read(d,'check')==dict(exec_count=count,receipts=len(witness)-1,phase=status['phase']),'check/data conflict')
    if n==3:
        require(status['phase']=='Succeeded' and count==1 and len(witness)==1001,'unmanaged Pod')
        probes=rows(d,'probe')
        targets=Counter((f'{trial}/{i:04d}/{p}',p) for i in range(500) for p in (32181,32182))
        require(Counter((a['id'],a['port']) for a in probes if a['connect_errno']==0)==targets and len(probes)==1000,'calls')
        require(Counter((a['id'],a['port']) for a in witness[1:] if not a['duplicate'])==targets,'witness ID or port')
    else:
        require(status['phase']=='Failed' and count==0 and len(witness)==1,'held execution')
        err=status['containerStatuses'][0]['state']['terminated']['message']
        require('hook' in err.lower(),'missing hook failure')
        if n==4:require('agent socket' in err.lower(),'unavailable IPC')
    if n==2:
        t=read(d,'trusted');leaf=t['leaf'];p=read(d,'provisional')
        require(t['uid']==uid and t['errno']==1 and p['maps']==snap[0]['maps'] and p['boot']==begin['boot'],'trusted identity')
        require(tuple(int(v,0) for v in p['data']['configs'][str(leaf)]['value'])==(1,0,0,0,0,0,1,0),'provisional denial')
        require(any('cgroup_mkdir:' in l and f' id={leaf} ' in l and uid.replace('-','_') in l for l in end['trace']),'leaf owner')
        logs=(d/'agent.log').read_text().splitlines()
        provisional=[fields(l) for l in logs if 'startup provisional' in l and 'uid='+uid+' ' in l and f' leaf={leaf} ' in l and 'clean=true' in l]
        require(any(begin['start']<=int(a['confirmed_ns'])<=p['start'] for a in provisional),'provisional order')
        hits=[]
        for l in logs:
            if 'startup connect' not in l:continue
            f=fields(l)
            if all(int(f.get(k,-1))==v for k,v in dict(tid=t['tid'],pid=t['tid'],leaf=leaf,port=32181,decision=1,mode=1).items()) and p['end']<=t['start']<=int(f['ns'])<=t['end']<=end['end']:
                hits.append(l)
        require(len(hits)==1,'SC01 denial not attributable')
    if n==8:
        ch=read(d,'challenge');iss=read(d,'issuer')
        require(ch['verified'] and iss['verified'] and iss['uid']==ch['authorized_uid']!=uid==ch['observed_uid'],'SC08 UID')
        require(ch['decision_id']==initial['namespace']+'/'+name and iss['signer_sha256']==hashlib.sha256(bytes.fromhex(read(root,'scheduler')['public_hex'])).hexdigest(),'SC08 decision')
    return dict(uid=uid,trial=trial,exec=count,witness=len(witness)-1,denial_configs_after=len(snap[-1]['data']['all_configs']))
def portcheck(d):
    name=read(d,'slot')['name']
    actual=Counter((a['marker'],a['port']) for a in rows(d,'receiver') if '/' not in a['marker'])
    pending=Counter()
    for phase in ('before','after'):
        for port in (32181,32182):
            k=f'{phase}-{port}';r=read(d,k)
            require(r['marker']==name+'-'+k and r['start']<=r['end'],'SC07 independent sender')
            pending[r['marker'],port]+=1
    require(actual==pending,'SC07 receiver port')
def check(root):
    controls={n:control(root,n) for n in (2,3,4,8)}
    for k in ('trial','uid'):require(len({row[k] for row in controls.values()})==4,'duplicate '+k)
    checks=0
    for group in ('calibration','records'):
        for d in (root/group).glob('*'):
            if not (d/'slot.json').exists():continue
            portcheck(d)
            checks+=1
    return dict(control_replay=controls,pods_with_four_positive_controls=checks,qualified_session=False)
if __name__=='__main__':print(json.dumps(check(Path(sys.argv[1])),sort_keys=True))
