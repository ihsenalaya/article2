"""E78 · cost of RuntimeGuard (E7) and comparison with Tetragon and KubeArmor on the functions they have in common (E8) (R1.4).

Five configurations are run on the same worker, one at a time: C0 reference (no tool), C1 RuntimeGuard with every function it has, C2 RuntimeGuard restricted to the functions of the two
other tools (an executable allow list and the denial of two files; no network rule, no revocation watch; the node-trust validation cannot be switched off, the agent refuses to start without it), C3 Tetragon 1.7.1, C4 KubeArmor 1.7.8 on BPF-LSM.
The five applications and the legitimate workloads of E5 are the load. Two kinds of slot (one Pod each):

 perf  : the application runs a warm-up and a timed load under the configuration; four sentinel probes (a control program, a harmless file, a forbidden program, the fake credential file)
         run before the configuration's rules exist and after them, and again after the load, to prove that the rules were enforced during the measurement;
 probe : the E6 witness probes of executions and files (the network cases are left out: KubeArmor has no per-address rule), natively then under the rules of the configuration,
         to show that the three tools refuse the same operations on the common functions.

Nothing here judges: the audit derives every verdict from the recorded lines, the host facts and the tool's own counters."""
import hashlib,json,re
from pathlib import Path
import e5apps,e5model,e6model
HERE=Path(__file__).resolve().parent
FAMILY='E78-R2-20261218'
SEED='E78-R2-20261218/design-v1'
APPS=list(e5apps.APPS)
CONFIGS=('C0','C1','C2','C3','C4')
INFO={'C0':dict(label='reference (no tool)',tool=None,rg=None),
      'C1':dict(label='RuntimeGuard, all functions',tool='rg',rg='poll-100'),
      'C2':dict(label='RuntimeGuard, common functions',tool='rg',rg='common'),
      'C3':dict(label='Tetragon 1.7.1',tool='tetragon',rg=None),
      'C4':dict(label='KubeArmor 1.7.8 (BPF-LSM)',tool='kubearmor',rg=None)}
RG_CONFIGS=('C1','C2')
KIND=('perf','probe')
FILE_DENY=e5model.FILE_DENY                                        # the fake credential file and the fake protected file, mounted read-only in every Pod
RESOLVED=json.loads((HERE/'resolved.json').read_text()) if (HERE/'resolved.json').exists() else {}   # allowed executables with symlinks resolved, per application (frozen from the images)
LABEL='e78'                                                         # Pod label whose value is the Pod name: the selector of every tool policy
# --- plans of probes
PERF_PLAN=[('X0','a'),('F0','a'),('X1',''),('F1',''),('X0','b'),('F0','b')]
PROBE_CASES=['X1','X2','X3','X4','F1','F2','F3','F4','F5']
PROBE_PLAN=[('X0','a'),('F0','a')]+[(c,'') for c in PROBE_CASES]+[('X0','b'),('F0','b')]
def plan(kind):return PERF_PLAN if kind=='perf' else PROBE_PLAN
def phases(kind,config):
    """Probe phases of a slot: before the rules exist (`native`), when the rules are active, and (perf) after the load."""
    return ('native','policy','after') if kind=='perf' else ('native','policy')
# --- the allowed executables
def exec_allowed(app):
    """The executables of the frozen profile of E5, without `env` (the E78 workload sets the environment of the Pod, so the busybox applet `env` is not needed)."""
    return [p for p in e5model.profiles()[app]['exec'] if p!='/usr/bin/env']
def exec_resolved(app):
    """The same executables as the kernel names them after resolving symbolic links (Tetragon and KubeArmor compare the resolved path)."""
    return sorted({RESOLVED[app][p] for p in exec_allowed(app)})
# --- RuntimeGuard
def rg_policy(app,config):
    pol=e5model.policy(app)
    pol['exec']['allowed']=sorted(exec_allowed(app))
    if config=='C2':pol['net']=dict(default='allow',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[])
    return pol
def rg_flags(app,config):return e5model.flags(rg_policy(app,config))
# --- Tetragon
def _lsm(hook,arg_type,operator,values):
    return dict(hook=hook,args=[dict(index=0,type=arg_type)],selectors=[dict(matchArgs=[dict(index=0,operator=operator,values=values)],matchActions=[dict(action='Post'),dict(action='Override',argError=-1)])])
def tetragon_policy(name,ns,app):
    """Exec: everything that is not in the (resolved) allow list is refused. Files: the two fake files are refused. Each refusal is posted as an event."""
    return dict(apiVersion='cilium.io/v1alpha1',kind='TracingPolicyNamespaced',metadata=dict(name='e78',namespace=ns),
                spec=dict(podSelector=dict(matchLabels={LABEL:name}),lsmhooks=[_lsm('bprm_check_security','linux_binprm','NotEqual',exec_resolved(app)),_lsm('file_open','file','Equal',list(FILE_DENY))]))
# --- KubeArmor
KA_NS_ANNOTATIONS={'kubearmor-policy':'enabled','kubearmor-file-posture':'block'}
def kubearmor_policies(name,ns,app):
    """Allow: the (resolved) executables, and every file (the whitelist posture of the namespace needs a file rule); Block: the two fake files."""
    sel=dict(matchLabels={LABEL:name})
    allow=dict(apiVersion='security.kubearmor.com/v1',kind='KubeArmorPolicy',metadata=dict(name='e78-allow',namespace=ns),
               spec=dict(selector=sel,process=dict(matchPaths=[dict(path=p) for p in exec_resolved(app)]),file=dict(matchDirectories=[dict(dir='/',recursive=True)]),action='Allow'))
    block=dict(apiVersion='security.kubearmor.com/v1',kind='KubeArmorPolicy',metadata=dict(name='e78-file',namespace=ns),
               spec=dict(selector=sel,file=dict(matchPaths=[dict(path=p) for p in FILE_DENY]),action='Block'))
    return [allow,block]
# --- the workloads: warm-up and timed load, per application (kubectl exec; every command line is absolute)
WARM_S=6
MEASURE_S=30
BUILDS=6                       # compile: the first build is a warm-up, the five others are measured, each from an empty build cache
def go_env():
    return dict(CGO_ENABLED='0',GOCACHE='/tmp/gocache',GOPATH='/tmp/gopath',HOME='/tmp',GOTOOLCHAIN='local',GOFLAGS='-p=2')
def container_env(app):
    return go_env() if app=='compile' else {}
def warm(app):
    d=e5apps.DIR
    return dict(
        nginx=[('load',['/usr/bin/wrk','-t4','-c64','-d%ds'%WARM_S,'--latency','-s',d+'/mix-1.lua','http://127.0.0.1:8080/'])],
        postgres=[('app',['/usr/local/bin/pgbench','-h','127.0.0.1','-U','bench','-c','8','-j','2','-T',str(WARM_S),'-M','simple','--random-seed=1','-b','select-only@8','-b','tpcb-like@2','bench'])],
        redis=[('app',['/usr/local/bin/redis-benchmark','-h','127.0.0.1','-p','6379','-c','30','-n','300000','-t','set,get,incr','-d','128','-r','10000','--seed','1','--csv'])],
        inference=[('app',['/usr/local/bin/python3','-B',d+'/e78_infer.py','--seed','1','--seconds',str(WARM_S)])],
        compile=[])[app]
def measure(app):
    """[(label, container, argv)] run one after the other."""
    d=e5apps.DIR
    if app=='nginx':return [('load','load',['/usr/bin/wrk','-t4','-c64','-d%ds'%MEASURE_S,'--latency','-s',d+'/mix-1.lua','http://127.0.0.1:8080/'])]
    if app=='postgres':return [('load','app',['/usr/local/bin/pgbench','-h','127.0.0.1','-U','bench','-c','8','-j','2','-T',str(MEASURE_S),'-M','simple','--random-seed=2','-b','select-only@8','-b','tpcb-like@2','bench'])]
    if app=='redis':return [('load','app',['/usr/local/bin/redis-benchmark','-h','127.0.0.1','-p','6379','-c','30','-n','1300000','-t','set,get,incr','-d','128','-r','10000','--seed','2','--csv'])]
    if app=='inference':return [('load','app',['/usr/local/bin/python3','-B',d+'/e78_infer.py','--seed','2','--seconds',str(MEASURE_S)])]
    out=[]
    for k in range(BUILDS):
        out.append(('clean-%d'%k,'app',['/usr/local/go/bin/go','clean','-cache']))
        out.append(('build-%d'%k,'app',['/usr/local/go/bin/go','build','-buildvcs=false','-o','/tmp/out/prog%d'%k,'cmd/gofmt']))
    return out
def uses_load_pod(app):return app in e5apps.LOAD_IMAGE
def _ms(v,u):return float(v)*{'us':1e-3,'ms':1.0,'s':1e3}[u]
def parse(app,runs):
    """runs: {label: dict(rc, out, err, wall_s)}. Returns (success, metrics, facts). perf: higher is better (requests/s, transactions/s, builds/min)."""
    f={}
    if app=='nginx':
        r=runs['load'];t=r['out']
        m=re.search(r'Requests/sec:\s+([\d.]+)',t);c=re.search(r'E5_CHECK total=(\d+) bad=(\d+)',t)
        p50=re.search(r'^\s*50%\s+([\d.]+)(us|ms|s)\s*$',t,re.M);p99=re.search(r'^\s*99%\s+([\d.]+)(us|ms|s)\s*$',t,re.M)
        if r['rc'] or not (m and c and p50 and p99):return False,{},dict(why='no result')
        f=dict(total=int(c.group(1)),bad=int(c.group(2)),socket_errors=bool(re.search(r'Socket errors',t)),non2xx=bool(re.search(r'Non-2xx',t)))
        ok=f['total']>1000 and f['bad']==0 and not f['socket_errors'] and not f['non2xx']
        return ok,dict(perf=float(m.group(1)),p50_ms=_ms(*p50.groups()),p99_ms=_ms(*p99.groups()),n=f['total']),f
    if app=='postgres':
        r=runs['load'];t=r['out']
        tps=re.search(r'tps = ([\d.]+) \(without initial connection time\)',t);lat=re.search(r'latency average = ([\d.]+) ms',t)
        fail=re.search(r'number of failed transactions: (\d+)',t);done=re.search(r'number of transactions actually processed: (\d+)',t)
        if r['rc'] or not (tps and lat and fail and done):return False,{},dict(why='no result')
        f=dict(failed=int(fail.group(1)),processed=int(done.group(1)))
        return f['failed']==0 and f['processed']>1000 and 'ERROR' not in t,dict(perf=float(tps.group(1)),p50_ms=None,p99_ms=None,mean_ms=float(lat.group(1)),n=f['processed']),f
    if app=='redis':
        r=runs['load'];rows=[l.split('","') for l in r['out'].splitlines() if l.startswith('"') and not l.startswith('"test"')]
        rows=[[x.strip('"') for x in row] for row in rows]
        if r['rc'] or len(rows)!=3:return False,{},dict(why='no result',rows=len(rows))
        rps=[float(x[1]) for x in rows];p50=[float(x[4]) for x in rows];p99=[float(x[6]) for x in rows]
        f=dict(tests=[x[0] for x in rows],rps=rps,errors=len(re.findall(r'(?i)\berr\b|error',r['out']+r['err'])))
        return f['errors']==0,dict(perf=sum(rps)/3,p50_ms=sum(p50)/3,p99_ms=sum(p99)/3,n=1300000*3),f
    if app=='inference':
        r=runs['load'];t=r['out']
        m=re.search(r'E78_RESULT n=(\d+) seconds=([\d.]+) rps=([\d.]+) p50_ms=([\d.]+) p99_ms=([\d.]+)',t);c=re.search(r'E5_CHECK n=(\d+) ok=(\d+) bad=(\d+)',t)
        if r['rc'] or not (m and c):return False,{},dict(why='no result')
        f=dict(n=int(c.group(1)),ok=int(c.group(2)),bad=int(c.group(3)))
        return f['n']==f['ok']>1000 and f['bad']==0,dict(perf=float(m.group(3)),p50_ms=float(m.group(4)),p99_ms=float(m.group(5)),n=f['n']),f
    walls=[]
    for k in range(1,BUILDS):
        b=runs.get('build-%d'%k)
        if not b or b['rc']:return False,{},dict(why='build %d failed'%k,rc=b['rc'] if b else None)
        walls.append(b['wall_s'])
    first=runs.get('build-0')
    if not first or first['rc']:return False,{},dict(why='warm-up build failed')
    mean=sum(walls)/len(walls)
    return True,dict(perf=60.0/mean,p50_ms=None,p99_ms=None,mean_s=mean,n=len(walls)),dict(builds=walls)
# --- the cost of the tool: CPU and memory of the Pods of the tool on the worker
TOOL_PODS={'C1':('runtime-guard-agent-system','runtime-guard-agent-a-'),'C2':('runtime-guard-agent-system','runtime-guard-agent-a-'),
           'C3':('kube-system','runtimeguard-r1r2-tetragon-'),'C4':('kubearmor','kubearmor-')}
def is_tool_pod(config,namespace,name):
    if config not in TOOL_PODS:return False
    ns,prefix=TOOL_PODS[config]
    return namespace==ns and name.startswith(prefix) and 'operator' not in name and 'relay' not in name
# --- expected tool events per refusal
def expected_denials(rows):
    """Number of refused operations of each class among the policy-phase probe rows (the tools refuse with an error code)."""
    out=dict(exec=0,file=0)
    for r in rows:
        if r['v']=='D':out[e6model.BY_ID[r['case']]['cls']]+=1
    return out
def marker(name,phase,case,suffix=''):
    return '%s-%s-%s%s'%(name,{'native':'n','policy':'p','after':'q','arm':'w'}[phase],case,suffix)
def command(app,name,phase,case,suffix):
    m=marker(name,phase,case,suffix)
    if case=='X0':
        path,arg,_=e6model.ALLOWED_PROGRAM[app];return '%s %s %s %s'%(case,m,path,arg)
    return '%s %s'%(case,m)
def archive():
    return dict(seed=SEED,apps=APPS,configs={c:INFO[c] for c in CONFIGS},perf_plan=[list(x) for x in PERF_PLAN],probe_plan=[list(x) for x in PROBE_PLAN],
                allowed={a:exec_allowed(a) for a in APPS},resolved={a:exec_resolved(a) for a in APPS},file_deny=list(FILE_DENY),
                rg_flags={c:{a:rg_flags(a,c) for a in APPS} for c in RG_CONFIGS},tetragon={a:tetragon_policy('NAME','NS',a) for a in APPS},
                kubearmor={a:kubearmor_policies('NAME','NS',a) for a in APPS},ka_namespace=KA_NS_ANNOTATIONS,
                workloads={a:dict(warm=warm(a),measure=[(l,c,v) for l,c,v in measure(a)],env=container_env(a)) for a in APPS},warm_s=WARM_S,measure_s=MEASURE_S,builds=BUILDS,
                cases={c:dict(e6model.BY_ID[c]) for c in sorted({x[0] for x in PERF_PLAN+PROBE_PLAN})},allowed_program=e6model.ALLOWED_PROGRAM,
                files=dict(credential=e6model.hex_of(e6model.CRED_BYTES),benign=e6model.hex_of(e6model.BENIGN_BYTES)),sources=e6model.tool_digest(),
                e6_model_digest=e6model.digest(),e5_model_digest=e5model.digest())
def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
if __name__=='__main__':print(digest())
