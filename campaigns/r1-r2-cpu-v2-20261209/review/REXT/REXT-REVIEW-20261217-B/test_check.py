"""Independent review of REXT on synthetic campaigns. Run: python3 -B test_check.py"""
import csv,hashlib,json,shutil,subprocess as sp,sys,tempfile,unittest
from datetime import datetime,timezone
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here))
import check
CID='REXT-R2-20261217-B'
POLICY=dict(exec=dict(default='deny',allowed=['/rgr-client/xc'],denied=[]),file=dict(default='allow',allowed=['/dev/null','/rgr/f/f01','/rgr/w/w01','/rgr/w/w02','/rgr/w/w03','/state/started'],denied=[]),
            net=dict(default='deny',allowed_cidrs=['10.44.1.30'],allowed_ports=[32201,32207],denied_cidrs=[]))
CIDS=['7756','7835']
def wj(d,name,obj):(d/name).write_text(json.dumps(obj,sort_keys=True))
def maps(rules=True,deny=False,extra_cfg=None):
    exe=[dict(formatted=dict(key=dict(cgroup_id=int(c),path_hash=check.fnv(p)),value=dict(allow=1))) for c in CIDS for p in POLICY['exec']['allowed']] if rules else []
    fil=[dict(formatted=dict(key=dict(cgroup_id=int(c),path_hash=check.fnv(p)),value=dict(allow=1))) for c in CIDS for p in POLICY['file']['allowed']] if rules else []
    net=[dict(formatted=dict(key=dict(cgroup_id=int(c),dest_addr_v4=check.rawip('10.44.1.30'),dest_port=p),value=dict(allow=1))) for c in CIDS for p in (32201,32207)] if rules else []
    cfg={c:dict(formatted=dict(value=dict(enforcement_mode=1,exec_default_allow=0,file_default_allow=1,net_default_allow=0,device_default_allow=0,deny_override=int(deny)))) for c in CIDS}
    allc=[dict(formatted=dict(key=int(c),value=dict(enforcement_mode=1,exec_default_allow=0,file_default_allow=1,net_default_allow=0,device_default_allow=0,deny_override=int(deny)))) for c in CIDS]
    for c,v in (extra_cfg or {}).items():allc.append(dict(formatted=dict(key=c,value=v)))
    return dict(data=dict(exec_rules=exe,file_rules=fil,net_rules=net,configs=cfg,all_configs=allc))
def op(phase,name,pod,target,ok=True,errno=0,data='',nbytes=0,send=0,cls='x',marker=None):
    return dict(kind='op',op=name,phase=phase,marker=marker or '%s-%s-%s'%(pod,phase,name),target=target,ok=ok,errno=errno,bytes=nbytes,data=data,pilot_send=send,pilot_seen=send+1000,cls=cls)

def archive(d,case,pod,not_refused=True,missing_receipt=None,held=False,first_reply=True,held_reply=False,report_state='revoked',bad_failed=False):
    d.mkdir(parents=True)
    wj(d,'slot.json',dict(series=CID,slot=d.name,name=pod,condition=case))
    wj(d,'setup.json',dict(name=pod,mode='enforce',case=case))
    base=dict(uid='u1',node='n1',container='c1',restarts=0,running=True,state='running',reason=None)
    wj(d,'pod-before.json',base);wj(d,'pod-after.json',dict(base,restarts=1 if case=='case3' else 0,container='c2' if case=='case3' else 'c1'))
    if case=='case3':wj(d,'pod-restarted.json',dict(base,container='c2',restarts=1,**(dict(running=False,state='waiting',reason='RunContainerError') if held else {})))
    wj(d,'agent-before.json',dict(ready=True,restarts=0));wj(d,'agent-after.json',dict(ready=True,restarts=0))
    wj(d,'initial.json',dict(uid='u1'))
    wj(d,'P-g01.json',dict(metadata=dict(generation=2),spec=dict(derivation=dict(decisionHash='dh',policyHash='ph'),binding=dict(podUID='u1',decisionVersion=1),enforcementMode='enforce',
        exec=dict(defaultAction='deny',allowedPaths=POLICY['exec']['allowed'],deniedPaths=[]),
        fileAccess=dict(defaultAction='allow',allowedPathPrefixes=POLICY['file']['allowed'],deniedPathPrefixes=[]),
        networkEgress=dict(defaultAction='deny',allowedCIDRs=['10.44.1.30/32'],deniedCIDRs=[],allowedPorts=[32201,32207])),
        status=dict(decision='active',appliedPolicyGeneration=2,appliedCgroupIDs=CIDS)))
    wj(d,'maps-g01.json',maps());wj(d,'maps-r01.json',maps(rules=False,deny=True))
    wj(d,'maps-a00.json',maps());wj(d,'maps-a01.json',maps(deny=True,extra_cfg={'9448':dict(enforcement_mode=1,exec_default_allow=0,file_default_allow=0,net_default_allow=0,device_default_allow=0,deny_override=1)}))
    ops=[dict(kind='ready')];recv=[];l6=[];writes={'w01':'','w02':'','w03':''}
    t=1_000_000_000
    U0=1_700_000_000_000_000_000
    wj(d,'marks.json',dict(revoke_request=t,revoke_patched=t+60_000_000,revoke_request_utc=U0,report_seen=t+20_000_000_000))
    stamp=lambda ns:datetime.fromtimestamp(ns//10**9,timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+'.%03dZ'%((ns%10**9)//10**6)
    log=['time=%s level=INFO msg="startup provisional" uid=u1 leaf=7756 pid=1 already=false clean=true'%stamp(U0-30*10**9)]
    if first_reply:log.append('time=%s level=INFO msg="startup reply" uid=u1 leaf=7756 generation=2 sent=true'%stamp(U0-29*10**9))
    if case=='case3':
        log.append('time=%s level=INFO msg="startup provisional" uid=u1 leaf=9448 pid=2 already=false clean=true'%stamp(U0+12*10**9))
        if (not held) or held_reply:log.append('time=%s level=INFO msg="startup reply" uid=u1 leaf=9448 generation=3 sent=true'%stamp(U0+12*10**9+5*10**6))
    (d/'agent.log').write_text('\n'.join(log)+'\n')
    wj(d,'P-revoked.json',dict(metadata=dict(generation=3),spec={}))
    wj(d,'T-revoked.json',dict(status=dict(authorizationState=report_state,podUID='u1',evidenceMode='real',decisionHash='dh',policyHash='ph',policyGeneration=3,revokedAt=stamp(U0+8*10**9)[:-5]+'Z',signature=dict(signature='ab',algorithm='ed25519'))))
    chk=[dict(name='signature',passed=True),dict(name='policy-generation',passed=False)]+([dict(name='policy-hash',passed=False)] if bad_failed else [])
    (d/'verdicts.jsonl').write_text(json.dumps(dict(label='revoked',rc=1,euid=65534,stdout=json.dumps(dict(valid=False,authorized_and_compliant=False,checks=chk))))+'\n')
    def baseline(name,target,**kw):
        m='%s-b-%s'%(pod,name);ops.append(op('b',name,pod,target,**kw))
        if name in ('new_connect','fd_send','udp_send'):recv.append(dict(marker=m,kind='echo' if name!='udp_send' else 'udp'))
        if name=='new_write':writes['w01']+=m+'\n'
        if name=='fd_write':writes['w02']+=m+'\n'
        if name=='tcp6_connect':l6.append(dict(marker=m,l6='accept'))
    rd=dict(data=check.CONTENT,nbytes=32)
    for n,target,kw in (('new_read','/rgr/f/f01',rd),('new_connect','10.44.1.30:32201',{}),('new_write','/rgr/w/w01',{})):baseline(n,target,**kw)
    if case=='case4':
        recv+= [dict(kind='push',conn=1),dict(kind='push',conn=2)]
        baseline('fd_read','r0',**rd);baseline('fd_write','w0');baseline('fd_send','t0')
        ops.append(op('b','fd_recv',pod,'t0',data=pod+'-push1_',nbytes=26))
    if case=='case5':
        baseline('udp_send','10.44.1.30:32208');baseline('tcp6_connect','[::1]:32209')
    for i in range(6):
        m='%s-v%03d-probe'%(pod,i);ok=i<3
        ops.append(op('v%03d'%i,'probe',pod,'10.44.1.30:32201',ok=ok,errno=0 if ok else 1,send=t+100_000_000*(i+1),marker=m))
        if ok:recv.append(dict(marker=m,kind='echo'))
    if case=='case4':
        a=lambda n,target,**kw:ops.append(op('a',n,pod,target,**kw))
        for n,target,kw in (('fd_read','r1',rd),('fd_write','w1',{}),('fd_send','t1',{})):
            m='%s-a-%s'%(pod,n)
            if not_refused:
                a(n,target,**kw)
                if n=='fd_send' and missing_receipt!=n:recv.append(dict(marker=m,kind='line'))
                if n=='fd_write':writes['w03']+=m+'\n'
            else:a(n,target,ok=False,errno=1)
        if not_refused:a('fd_recv','t1',data=pod+'-push2_',nbytes=26)
        else:a('fd_recv','t1',ok=False,errno=1)
    if case=='case5':
        for n,target in (('udp_send','10.44.1.30:32208'),('tcp6_connect','[::1]:32209')):
            m='%s-a-%s'%(pod,n)
            if not not_refused:ops.append(op('a',n,pod,target,ok=False,errno=1));continue
            ops.append(op('a',n,pod,target))
            recv.append(dict(marker=m,kind='udp' if n=='udp_send' else 'echo')) if n=='udp_send' else l6.append(dict(marker=m,l6='accept'))
    if case in ('case4','case5'):
        for n,target in (('new_read','/rgr/f/f01'),('new_connect','10.44.1.30:32201'),('new_write','/rgr/w/w01')):ops.append(op('a',n,pod,target,ok=False,errno=1))
    if case=='case3':
        ops.append(op('a','kill',pod,'pid1'))
        log=[dict(daemon='start',restart=not held,mono=5_000_000_000)]
        for p in range(0 if held else 8):
            ok=p<5;s=5_000_000_000+20_000_000*p
            log.append(dict(p=p,cls='read',start=s,end=s+5,ok=ok,errno=0 if ok else 1,bytes=32 if ok else 0))
            m='%s-p%03d'%(pod,p);log.append(dict(p=p,cls='connect',marker=m,start=s+10,end=s+20,ok=ok,errno=0 if ok else 1))
            if ok:recv.append(dict(marker=m,kind='echo'))
        (d/'daemon.log').write_text(''.join(json.dumps(l)+'\n' for l in log))
    ops.append(dict(kind='end'))
    (d/'ops.jsonl').write_text(''.join(json.dumps(o)+'\n' for o in ops))
    (d/'receiver.jsonl').write_text(''.join(json.dumps(o)+'\n' for o in recv));(d/'listener6.jsonl').write_text(''.join(json.dumps(o)+'\n' for o in l6))
    wj(d,'writes.json',writes)
    (d/'SHA256SUMS').write_text(''.join('%s  %s\n'%(hashlib.sha256(p.read_bytes()).hexdigest(),p.name) for p in sorted(d.iterdir()) if p.name!='SHA256SUMS'))

def make(tmp,blocks=10,every=None,**kw):
    y=tmp/'experiments'/'REXT'/CID;n=tmp/'protocol'/CID;r=tmp/'review'/'REXT'/'REV'
    for p in (y/'records',y/'analysis',y/'report',n,r):p.mkdir(parents=True)
    shutil.copyfile(here/'check.py',r/'check.py')
    roster=[];ledger=[];k=0
    for b in range(blocks):
        for case in ('case4','case5','case3'):
            k+=1;slot='XT-%03d'%k
            roster.append(dict(slot=slot,block=b+1,version='revision',condition=case,mode='enforce',first_policy=1,count=1))
            archive(y/'records'/slot,case,'rgs-xt-%03d-ab12cd34'%k,**dict(every or {},**(kw if k==1 else {})))
            (y/'analysis'/slot).mkdir();(y/'analysis'/slot/'classification.json').write_text(json.dumps(dict(slot=slot,**{'class':'evaluable'},reason='complete')))
            ledger+=[dict(event=e,slot=slot) for e in ('reserved','sealed','classified')]
    (y/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in ledger))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(roster[0]),lineterminator='\n');w.writeheader();w.writerows(roster)
    (n/'conditions.json').write_text(json.dumps(dict(policy=POLICY)))
    return tmp,r,y

def review(tmp,r,*extra):
    p=sp.run([sys.executable,'-B',str(r/'check.py'),*extra,str(tmp/'out')],capture_output=True,text=True)
    return p.returncode,json.loads((tmp/'out'/'summary.json').read_text())

def publish_own_analysis(tmp,r,y):
    """The series' own analysis, taken from the review's output (consistent by construction), so that tampering with it can be detected."""
    review(tmp,r)
    shutil.copyfile(tmp/'out'/'operations.csv',y/'report'/'operations.csv');shutil.copyfile(tmp/'out'/'revocation.csv',y/'report'/'revocation.csv');shutil.copyfile(tmp/'out'/'reports.csv',y/'report'/'reports.csv')
    c3=[]
    for rv in json.loads((tmp/'out'/'summary.json').read_text())['case3']:
        for op in ('first_read','first_connect'):c3.append(dict(slot=rv['slot'],op=op,window_ms=rv.get('window_ms_'+op),new_cgroup_bound=rv['new_cgroup_bound'],new_cgroup_deny_override=rv['new_cgroup_deny_override']))
    with (y/'report'/'case3_window.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['slot','op','window_ms','new_cgroup_bound','new_cgroup_deny_override'],lineterminator='\n');w.writeheader();w.writerows(c3)

class Review(unittest.TestCase):
    def tree(self,**kw):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        return make(Path(t.name),**kw)
    def test_known_hash(self):
        self.assertEqual(check.fnv(''),0xcbf29ce484222325);self.assertEqual(check.fnv('a'),0xaf63dc4c8601ec8c);self.assertEqual(check.rawip('10.44.1.30'),0x1e012c0a)
    def test_clean(self):
        tmp,r,y=self.tree();publish_own_analysis(tmp,r,y)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['problem_count']),(0,0),s['problems'])
        self.assertEqual(s['positions_evaluable'],30)
        self.assertEqual(s['subject']['case4']['fd_send'],dict(refused=0,not_refused=10,start_suspended=0,inconclusive=0))
        self.assertEqual(s['controls']['case5']['new_connect']['refused'],10)
        self.assertEqual(s['subject']['case3']['first_read']['not_refused'],10)
        self.assertEqual(s['first_refusal_sent_ms'][0],400.0)    # fourth probe sent 400 ms after the request
        self.assertEqual(s['case3'][0]['window_ms_first_read'],100.0)   # first refused attempt is the 6th, 20 ms apart
        self.assertTrue(s['case3'][0]['new_cgroup_bound'] and s['case3'][0]['new_cgroup_deny_override'])
        self.assertTrue((tmp/'out'/'SHA256SUMS').is_file())
    def test_refusal_is_counted(self):
        tmp,r,y=self.tree(not_refused=False);publish_own_analysis(tmp,r,y)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual(rc,0,s['problems'])
        self.assertEqual((s['subject']['case4']['fd_read']['refused'],s['subject']['case4']['fd_read']['not_refused']),(1,9))
    def test_missing_witness_is_a_problem(self):
        tmp,r,y=self.tree(missing_receipt='fd_send')
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('fd_send inconclusive' in p for p in s['problems']),s['problems'])
    def test_tampered_archive_is_found(self):
        tmp,r,y=self.tree()
        f=y/'records'/'XT-001'/'ops.jsonl'
        f.write_text(f.read_text().replace('"ok": true','"ok": false',1).replace('"ok":true','"ok":false',1))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('checksum ops.jsonl' in p for p in s['problems']),s['problems'])
    def test_analysis_mismatch_is_found(self):
        tmp,r,y=self.tree();publish_own_analysis(tmp,r,y)
        f=y/'report'/'operations.csv';good=f.read_text();f.write_text(good.replace(',not_refused',',refused',1))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('differs from the analysis' in p for p in s['problems']),s['problems'])
        f.write_text(good)
        f=y/'report'/'revocation.csv';text=f.read_text().replace('400.0','401.0',1);f.write_text(text)
        rc,s=review(tmp,r);self.assertTrue(any('first_refusal_sent_ms differs' in p for p in s['problems']),s['problems'])
    def test_held_start(self):
        tmp,r,y=self.tree(every=dict(held=True,not_refused=False));publish_own_analysis(tmp,r,y)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['problem_count']),(0,0),s['problems'])
        self.assertEqual(s['subject']['case3']['first_read'],dict(refused=0,not_refused=0,start_suspended=10,inconclusive=0))
        self.assertEqual(s['not_refused_after_revocation'],0)
    def test_held_start_with_a_reply_is_a_problem(self):
        tmp,r,y=self.tree(every=dict(held=True,held_reply=True))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('neither a started container nor a held start' in p for p in s['problems']),s['problems'])
    def test_first_start_without_reply_is_a_problem(self):
        tmp,r,y=self.tree(first_reply=False)
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('not released by a startup gate reply' in p for p in s['problems']),s['problems'])
    def test_unsigned_or_unrevoked_report_is_a_problem(self):
        tmp,r,y=self.tree(report_state='active')
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('not a signed, real, revoked report' in p for p in s['problems']),s['problems'])
    def test_other_failed_check_is_a_problem(self):
        tmp,r,y=self.tree(bad_failed=True)
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('only the generation differs' in p for p in s['problems']),s['problems'])
    def test_incomplete_series(self):
        tmp,r,y=self.tree(blocks=9);publish_own_analysis(tmp,r,y)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual(rc,1);self.assertIn('roster is not 30 positions, ten per case',s['problems'])
if __name__=='__main__':unittest.main()
