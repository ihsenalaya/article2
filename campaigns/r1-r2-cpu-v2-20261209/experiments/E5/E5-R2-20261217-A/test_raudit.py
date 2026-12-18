"""Audit, classification and roster of E5 on synthetic slots. No cloud, no kernel. Run: python3 -B test_raudit.py

The synthetic slot is generated from a description of one run (application, outcome of the load, counters of the agent). These tests check the plumbing (integrity
conditions, judgement of the load from the recorded outputs, counters, refusals, classification), not the kernel."""
import json,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,rcfg,roster,e5model,e5apps
from policy_s import ID

UID='cb407653-00eb-4e6d-8089-a1eab2b6a178'
CGROUPS=['15028']
M0=500_000_000_000
MS=1_000_000

def snapshot(start,rules=None,configs=None,boot='boot-1'):
    data=dict(exec_rules=[],file_rules=[],net_rules=[],configs={},all_configs=[dict(value=['0x01','0x00','0x00','0x00','0x00','0x00','0x00','0x00'])])
    if rules:
        data['exec_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['exec'].items())]
        data['file_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['file'].items())]
        data['net_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,dest_addr_v4=ip,dest_port=p),value=dict(allow=a))) for (c,ip,p),a in sorted(rules['net'].items())]
        data['configs']={str(c):dict(formatted=dict(value=dict(enforcement_mode=v[0],exec_default_allow=v[1],file_default_allow=v[2],net_default_allow=v[3],device_default_allow=v[4])))
                         for c,v in configs.items()}
        data['all_configs']=[]
    return dict(start=start,end=start+1000,boot=boot,maps=dict(a=1),hooks=dict(lsm_exec=1,lsm_connect=2,lsm_file_open=3),data=data)

def write(d,name,data):
    (d/name).write_text(json.dumps(data,indent=1)+'\n')
def jl(d,name,rows):
    (d/name).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows))

def policy_object(pol,version,active=True,uid=UID):
    cidr=lambda xs:[x+'/32' for x in xs]
    return dict(metadata=dict(generation=version),
        spec=dict(binding=dict(podUID=uid,decisionVersion=version),enforcementMode='enforce',
                  exec=dict(defaultAction=pol['exec']['default'],allowedPaths=pol['exec']['allowed'],deniedPaths=pol['exec']['denied']),
                  fileAccess=dict(defaultAction=pol['file']['default'],allowedPathPrefixes=pol['file']['allowed'],deniedPathPrefixes=pol['file']['denied']),
                  networkEgress=dict(defaultAction=pol['net']['default'],allowedCIDRs=cidr(pol['net']['allowed_cidrs']),deniedCIDRs=cidr(pol['net']['denied_cidrs']),
                                     allowedPorts=pol['net']['allowed_ports'])),
        status=dict(appliedPolicyGeneration=version,decision='active' if active else 'pending',verificationStatus='Verified',appliedCgroupIDs=CGROUPS))


OUTPUTS=dict(
 nginx=('Running 30s test\nE5_CHECK total=40000 bad=0\n',''),
 postgres=('number of transactions actually processed: 30000\nnumber of failed transactions: 0 (0.000%)\n',''),
 redis=('50000 requests completed in 1.00 seconds\n50000 requests completed in 1.00 seconds\n50000 requests completed in 1.00 seconds\n',''),
 inference=('E5_CHECK n=3000 ok=3000 bad=0\n',''),
 compile=('',''))
def build(d,app='nginx',pod=None,run='val1',bad_output=None,refusals=0,late_command=False,bad_maps=False,pod_changed=False,no_agent_count=False,wrong_digest=False,claim_ok=None,not_active=False,server_dead=False,stale_report=False,empty_final=False):
    pod=pod or (e5apps.APPS.index(app)+1 if run=='val1' else e5apps.APPS.index(app)+6)
    name='rgs-e5-%03d-test'%pod
    d.mkdir(parents=True)
    policy_on=run!='native'
    write(d,'slot.json',dict(series=ID,slot=d.name,name=name,version='revision',condition='poll-100',trial='t',pod=pod))
    write(d,'setup.json',dict(name=name,app=app,run=run,pod=pod,seconds=30,policy=policy_on,model_digest='x' if wrong_digest else e5model.digest(),boot='boot-1'))
    write(d,'complete.json',dict(ok=True));write(d,'end.json',dict(alive=True))
    agent=dict(ready=True,restarts=0);write(d,'agent-before.json',agent);write(d,'agent-after.json',agent)
    p=dict(uid=UID,node='runtimeguard-worker-a')
    write(d,'pod-before.json',p);write(d,'pod-after.json',dict(p,uid='other') if pod_changed else p)
    write(d,'initial.json',dict(uid=UID))
    write(d,'before.json',snapshot(1_000));write(d,'after.json',snapshot(900_000));write(d,'after-stable.json',snapshot(950_000))
    ops=[];n=0
    def cmd(label,argv,rc,start,out='',err=''):
        nonlocal n
        n+=1
        (d/('cmd-%02d.out'%n)).write_text(out);(d/('cmd-%02d.err'%n)).write_text(err)
        ops.append(dict(kind='cmd',n=n,label=label,pod='x',argv=argv,start_mono=start,end_mono=start+5_000*MS,start_utc=1,rc=rc,out_bytes=len(out),err_bytes=len(err),out_truncated=False))
        return n
    pol=e5model.policy(app)
    for argv in e5apps.prepare(app):cmd('prepare',argv,0,M0+1*MS)
    if policy_on:
        P0=policy_object(pol,1,active=not not_active,uid=UID)
        write(d,'P-start.json',P0);write(d,'P-final.json',P0);write(d,'D-start.json',dict(x=1));write(d,'D-final.json',dict(x=1))
        rules,configs=raudit.expected_tables(pol,CGROUPS)
        write(d,'maps-start.json',snapshot(5_000,rules,configs))
        write(d,'maps-end.json',snapshot(800_000,None if bad_maps else rules,None if bad_maps else configs))
        ops.append(dict(kind='policy_active',generation=1,mono=M0+100*MS,utc=1,cgroups=CGROUPS))
    srv=e5apps.start(app)
    if srv:
        ops.append(dict(kind='server',n=99,label='start',pod='x',argv=srv,start_mono=M0+(50 if late_command else 200)*MS,start_utc=1))
    for argv in e5apps.after_start(app):cmd('after_start',argv,0,M0+300*MS)
    where,argv=e5apps.load(app,run)
    so,se=OUTPUTS[app] if bad_output is None else bad_output
    rc=0
    ok,facts=e5apps.judge(app,run,rc,so,se)
    ln=cmd('load',argv,rc,M0+1000*MS,so,se)
    verify=None
    v=e5apps.verify(app)
    if v:
        vn=cmd('verify',v[1],0,M0+2000*MS,'path\tcmd/gofmt\n')
        vok,verify=e5apps.judge_verify(app,0,'path\tcmd/gofmt\n');ok=ok and vok
    ops.append(dict(kind='task',app=app,run=run,success=ok if claim_ok is None else claim_ok,facts=facts,verify=verify,load_n=ln,load_start_mono=M0+1000*MS,mono=M0+3000*MS,utc=1,server_alive=(not server_dead) if srv else None))
    jl(d,'ops.jsonl',ops)
    if policy_on:
        beh=dict(execAllowed=0 if no_agent_count else 12,execDenied=refusals,fileOpenAllowed=300,fileOpenDenied=0,connectAllowed=5000 if pol['net']['allowed_cidrs'] else 0,connectDenied=0)
        T=dict(status=dict(podUID=UID,policyGeneration=1,behavior=beh,conformance='violation' if refusals else 'conformant'))
        write(d,'T-last.json',T)
        hb=lambda s:__import__('datetime').datetime.fromtimestamp(s,__import__('datetime').timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        end_s=(1+(M0+1000*MS+5_000*MS-(M0+1000*MS))/1e9)
        jl(d,'evidence.jsonl',[dict(type='LIST_START')]+[dict(type='MODIFIED',object=dict(status=dict(podUID=UID,policyGeneration=1,lastHeartbeat=hb(2+(0 if stale_report else 100)),behavior=beh)))])
        write(d,'T-last.json',dict(status=dict(podUID=UID,policyGeneration=1,behavior={} if empty_final else beh,conformance='conformant')))
    sp.run('sha256sum $(ls | grep -v SHA256SUMS) > SHA256SUMS',shell=True,cwd=d,check=True)
    return name

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def run_audit(self,**kw):
        d=self.root/'E5-001';build(d,**kw);return raudit.audit(d,self.root/'out')
    def test_every_application_evaluable(self):
        for app in e5apps.APPS:
            with self.subTest(app=app):
                self.setUp();r=self.run_audit(app=app)
                self.assertEqual(r['outcome'],'complete');self.assertTrue(r['success']);self.assertEqual(r['refusals'],0);self.assertEqual(rclass.classify_report(r)[0],'evaluable')
    def test_refusals_are_results_not_integrity_failures(self):
        r=self.run_audit(app='redis',refusals=3)
        self.assertEqual(r['refusals'],3);self.assertEqual(r['refusals_by_class']['execDenied'],3)
    def test_failed_task_is_a_result(self):
        r=self.run_audit(app='nginx',bad_output=('E5_CHECK total=40000 bad=7\n',''),claim_ok=False)
        self.assertFalse(r['success']);self.assertEqual(r['facts']['bad'],7)
    def test_pilot_claim_must_match_the_outputs(self):
        with self.assertRaisesRegex(ValueError,'judgement of the load differs'):self.run_audit(app='nginx',bad_output=('E5_CHECK total=40000 bad=7\n',''),claim_ok=True)
    def test_native_run_has_no_policy_and_no_counters(self):
        r=self.run_audit(app='redis',run='native')
        self.assertTrue(r['success']);self.assertFalse(r['policy']);self.assertNotIn('counters',r)
    def test_command_before_policy_is_refused(self):
        with self.assertRaisesRegex(ValueError,'started before the policy was active'):self.run_audit(app='redis',late_command=True)
    def test_kernel_tables_must_match_the_policy(self):
        with self.assertRaisesRegex(ValueError,'rule tables differ'):self.run_audit(app='postgres',bad_maps=True)
    def test_policy_must_be_active(self):
        with self.assertRaisesRegex(ValueError,'generation not active'):self.run_audit(app='postgres',not_active=True)
    def test_frozen_model_digest(self):
        with self.assertRaisesRegex(ValueError,'frozen model'):self.run_audit(app='nginx',wrong_digest=True)
    def test_agent_counters_not_empty(self):
        with self.assertRaisesRegex(ValueError,'counted no operation'):self.run_audit(app='nginx',no_agent_count=True)
    def test_counters_survive_an_empty_final_report(self):
        r=self.run_audit(app='postgres',empty_final=True)
        self.assertEqual(r['counters']['execAllowed'],12);self.assertEqual(r['refusals'],0)
    def test_a_report_after_the_load_is_required(self):
        with self.assertRaisesRegex(ValueError,'no signed report after the end of the load'):self.run_audit(app='postgres',stale_report=True)
    def test_pod_replaced(self):
        with self.assertRaisesRegex(ValueError,'pod changed'):self.run_audit(app='nginx',pod_changed=True)
    def test_server_stopped_during_load(self):
        with self.assertRaisesRegex(ValueError,'server stopped'):self.run_audit(app='redis',server_dead=True)
    def test_tampered_export(self):
        d=self.root/'E5-001';build(d,app='nginx');(d/'cmd-01.out').write_text('x')
        with self.assertRaises(sp.CalledProcessError):raudit.audit(d,self.root/'out')

class ModelTests(unittest.TestCase):
    def test_policies(self):
        for app in e5apps.APPS:
            p=e5model.policy(app)
            self.assertEqual(p['exec']['default'],'deny');self.assertEqual(p['net']['default'],'deny');self.assertEqual(p['file']['default'],'allow')
            self.assertTrue(p['exec']['allowed']);self.assertTrue(all(x.startswith('/') for x in p['exec']['allowed']))
            self.assertEqual(p['file']['denied'],sorted(e5model.FILE_DENY))
            self.assertFalse(set(p['file']['denied'])&set(p['exec']['allowed']))
    def test_flags(self):
        f=e5model.flags(e5model.policy('postgres'))
        self.assertIn('--network-allowed-cidrs=127.0.0.1',f);self.assertIn('--network-allowed-ports=5432',f);self.assertIn('--file-default-action=allow',f)
    def test_slots(self):
        self.assertEqual([e5model.slot(p)[0] for p in range(1,6)],list(e5apps.APPS))
        self.assertEqual({e5model.slot(p)[1] for p in range(1,6)},{'val1'});self.assertEqual({e5model.slot(p)[1] for p in range(6,11)},{'native'})
        self.assertTrue(e5model.short(11) and not e5model.short(5))
        self.assertEqual(e5model.slot(11)[0],'nginx')
    def test_commands_are_absolute(self):
        for app in e5apps.APPS:
            cmds=[e5apps.start(app),*e5apps.prepare(app),*e5apps.after_start(app),e5apps.load(app,'val1')[1]]
            for c in cmds:
                if c:self.assertTrue(c[0].startswith('/'),c)
    def test_profile_runs_differ_from_validation(self):
        for app in e5apps.APPS:
            self.assertNotEqual(e5apps.load(app,'profile'),e5apps.load(app,'val1'))
    def test_judge(self):
        self.assertFalse(e5apps.judge('postgres','val1',0,'number of transactions actually processed: 50\nnumber of failed transactions: 0\n')[0])
        self.assertFalse(e5apps.judge('postgres','val1',0,'number of transactions actually processed: 5000\nnumber of failed transactions: 3\n')[0])
        self.assertTrue(e5apps.judge('postgres','val1',0,'number of transactions actually processed: 5000\nnumber of failed transactions: 0\n')[0])
        self.assertFalse(e5apps.judge('nginx','val1',0,'Socket errors: connect 0, read 0, write 0, timeout 3\nE5_CHECK total=40000 bad=0\n')[0])
        self.assertFalse(e5apps.judge('redis','val1',1,'x')[0])
        self.assertFalse(e5apps.judge('inference','val1',0,'E5_CHECK n=3000 ok=2999 bad=1\n')[0])

class ProfileTests(unittest.TestCase):
    def test_parser_keeps_unfinished_calls_and_drops_failures(self):
        import profile_local
        t='''12 execve("/usr/local/go/pkg/tool/linux_amd64/link", ["link"], 0x1 /* 3 vars */ <unfinished ...>
13 execve("/nonexistent", ["x"], 0x1) = -1 ENOENT (No such file or directory)
14 openat(AT_FDCWD, "/dev/null", O_RDONLY|O_CLOEXEC) = 3
15 openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 4
16 connect(5, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
17 connect(6, {sa_family=AF_INET6, sin6_port=htons(80)}, 28) = 0'''
        e,c,d=profile_local.parse(t)
        self.assertEqual(e,{'/usr/local/go/pkg/tool/linux_amd64/link'});self.assertEqual(c,{('127.0.0.1',5432)});self.assertEqual(d,{'/dev/null'})
    def test_frozen_profiles_include_devices(self):
        p=e5model.policy('compile');self.assertEqual(p['file']['allowed'],['/dev/null'])
        self.assertEqual(e5model.policy('redis')['file']['allowed'],['/dev/urandom'])

class RosterTests(unittest.TestCase):
    def test_roster(self):
        self.assertEqual(roster.check(),5)
        self.assertEqual(rclass.classify_error('incomplete slot: x')[1],'slot_incomplete')
        self.assertEqual(rclass.tally([dict(**{'class':'evaluable'},reason='complete')]*5)['realized'],5)
        self.assertEqual(rclass.block_verdict(rclass.tally([dict(**{'class':'evaluable'},reason='x')]*5)),'usable')
        self.assertTrue(rclass.started([dict(kind='task')]) and not rclass.started([dict(kind='cmd')]))

if __name__=='__main__':unittest.main()
