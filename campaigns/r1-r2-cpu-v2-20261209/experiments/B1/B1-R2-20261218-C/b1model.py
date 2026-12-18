"""B1 · event loss and the INCOMPLETE verdict (R2.10). Definitions shared by the roster, the pilot, the audit and the report.

A slot is one fresh Pod authorised by a signed decision whose policy allows the target file (ladder, mixed: a sleeping Pod and the generator started by kubectl exec; attribution: the wrapper of the initial device). The generator (rategen) opens the target for LOAD_S seconds at an offered rate;
three windows of WINDOW_S seconds (before, during, after the load) each end with a signed report that is archived and verified. The node counters Generated, Emitted and Dropped are read
from the BPF map before and after the load, as numbers."""
import hashlib,json,random
import e5model
FAMILY='B1-R2-20261218'
SEED='B1-R2-20261218/design-v1'
LOAD_S=10
WINDOW_S=30
TARGET='/etc/hostname'                    # opened read-only by the generator; allowed by the policy of the Pod
LEVELS=[('L1',100),('L2',1000),('L3',10000),('L4',50000),('L5',100000),('L6',150000),('L7',200000),('L8',250000),('L9',400000),('L10',0)]   # offered opens per second, 0 = no limit
REPEATS=3
MIXED=3
UNFIXED_MIXED=3                          # the same mixed slot under the agent of the earlier series (without the priority of the violation), run last
ARMS=('revision','unfixed')
ATTRIBUTION=(('A1','the generator without opening the target; initial trigger (kubectl exec touch of the gate file)'),
             ('A2','1 000 attempts on the target; initial trigger (kubectl exec touch of the gate file)'),
             ('A3','1 000 attempts on the target; gate file created from the host, outside the measured cgroup'))
ATTRIBUTION_REPEATS=3
ATTRIBUTION_ATTEMPTS=1000
ATTRIBUTION_RATE=ATTRIBUTION_ATTEMPTS//LOAD_S         # 100 attempts per second for LOAD_S seconds
KIND=('ladder','mixed','attribution')
LINGER_S=100                             # the wrapper of the initial device keeps the Pod alive after the generator (the historical device slept 90 s) so that two signed reports follow the load
GATE_DIR='/rgr/g'                        # host directory mounted read-write in the Pod: the gate file of the wrapper
WRAPPER='gate=$1; shift; while [ ! -f "$gate" ]; do sleep 0.2; done; "$0" "$@"; sleep %d'%LINGER_S   # the wrapper of the historical B1 device (sh, gate loop, generator, linger)
def gate_path(name):return GATE_DIR+'/'+name
IMAGE='redis'                            # a local image with /bin/sleep; the Pod only sleeps (or runs the generator, A3), the load comes from kubectl exec
APP='b1'
SLEEP='/bin/sleep'
TOUCH='/bin/touch'                       # busybox applets of the (alpine) application image: sleep and touch are in /bin
BUSYBOX='/bin/busybox'                   # sleep and touch are applets of busybox: the kernel resolves the symbolic links, the file executed is /bin/busybox
GENERATOR='/rgr/b1/rategen'
FILE_DENY=tuple(e5model.FILE_DENY)       # the fake credential file and the fake protected file (mounted read-only in the Pod): one open of the first is a recorded violation
CONFIGS=('B1',)
RG_CONFIGS=('B1',)
INFO={'B1':dict(label='RuntimeGuard agent with the corrected verdict priority, 1 MiB ring buffer, 2 vCPU',tool='rg',rg='b1')}
MODES=('enforce',)                       # one enforcement mode: in the development session a Pod whose decision says `audit` still had its `sleep` refused, so the mode is not a variable of this series
def rg_policy(mode='enforce'):
    """Policy of the Pod, the same for every slot: the executables of the devices only (the generator, and the busybox applets `sleep` and `touch` of the wrapper), every file may be opened but the two fake files,
    no network. `mode` is the enforcement mode of the signed decision."""
    assert mode in MODES
    allowed=[SLEEP,TOUCH,BUSYBOX,GENERATOR]
    return dict(app=APP,mode=mode,exec=dict(default='deny',allowed=sorted(set(allowed)),denied=[]),file=dict(default='allow',allowed=[],denied=sorted(FILE_DENY)),
                net=dict(default='deny',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[]))
def rg_flags(mode='enforce'):
    pol=rg_policy(mode)
    out=e5model.flags(pol)
    assert out[0]=='--exec-enforcement-mode=enforce'
    out[0]='--exec-enforcement-mode='+mode
    return out
def slot_plan(kind,level,rate):
    """What a slot does, written into setup.json so that the audit does not guess. device `plain`: the Pod sleeps and the generator is started by kubectl exec; device `wrapper`: the Pod runs the wrapper of
    the initial device (sh, gate loop, generator, linger) and the gate file is created by `kubectl exec touch` (trigger `exec`) or by the host (trigger `host`)."""
    if kind=='attribution':
        return dict(kind=kind,level=level,device='wrapper',trigger='host' if level=='A3' else 'exec',target=None if level=='A1' else TARGET,rate=ATTRIBUTION_RATE,load_s=LOAD_S,procs=1,
                    attempts_expected=ATTRIBUTION_ATTEMPTS,violation=False,windows=['during','after'])
    return dict(kind=kind,level=level,device='plain',trigger='exec',target=TARGET,rate=rate,load_s=LOAD_S,procs=1,attempts_expected=None if rate==0 else rate*LOAD_S,violation=kind=='mixed',windows=['before','during','after'])
# Expected conformance of each signed report. `loss`: events were dropped during the window (the report says eventsDroppedSinceLastEvidence > 0); `violation`: a refusal is recorded for the Pod
# (the denied counters of the report are cumulative since the Pod started). The agent of the series gives the violation priority over the incomplete verdict; the agent of the earlier series (arm `unfixed`) lets the
# loss of events replace it in the window where events were lost.
def expected(loss,violation,arm='revision'):
    assert arm in ARMS
    if violation:return 'incomplete' if (loss and arm=='unfixed') else 'violation'
    return 'incomplete' if loss else 'conform'
VALID={'conform':True,'incomplete':False,'violation':True}                # `valid` of the external verifier for each conformance
AUTHORIZED_AND_COMPLIANT={'conform':True,'incomplete':False,'violation':False}
DENIED_KEYS=('execDenied','fileOpenDenied','connectDenied','deviceAccessDenied')
def rows():
    """The planned slots in a fixed pseudo-random order inside each kind (seed): ladder, then the mixed case, then the attribution controls (agent with the priority), then the mixed case again under the agent without it."""
    rng=random.Random(SEED+'/roster-v1')
    ladder=[dict(kind='ladder',level=l,rate=r,repeat=k,version='revision') for l,r in LEVELS for k in range(1,REPEATS+1)]
    rng.shuffle(ladder)
    mixed=[dict(kind='mixed',level='M',rate=0,repeat=k,version='revision') for k in range(1,MIXED+1)]
    attr=[dict(kind='attribution',level=c,rate=ATTRIBUTION_RATE,repeat=k,version='revision') for c,_ in ATTRIBUTION for k in range(1,ATTRIBUTION_REPEATS+1)]
    rng.shuffle(attr)
    unfixed=[dict(kind='mixed',level='M',rate=0,repeat=k,version='unfixed') for k in range(1,UNFIXED_MIXED+1)]
    out=ladder+mixed+attr+unfixed
    for i,r in enumerate(out,1):r['slot']='B1-%03d'%i
    return out
def parse_rategen(text):
    """The last JSON line of the generator output. Returns dict(attempted,failed,rate,seconds,processes,elapsed_ns,first_errno) or None."""
    for line in reversed(text.strip().splitlines()):
        try:d=json.loads(line)
        except ValueError:continue
        if d.get('rategen')==1:return d
    return None
def achieved_rate(r):
    """Opens per second really attempted: attempts over the elapsed time of the generator."""
    return r['attempted']/(r['elapsed_ns']/1e9) if r and r['elapsed_ns'] else None
def identity(before,after):
    """dGenerated = dEmitted + dDropped on the node counters of the same interval. before/after: dict(generated,emitted,dropped) of integers. Returns (holds, deltas)."""
    d={k:after[k]-before[k] for k in ('generated','emitted','dropped')}
    return d['generated']==d['emitted']+d['dropped'],d
def archive():
    return dict(image=IMAGE,generator=GENERATOR,file_deny=list(FILE_DENY),policies={m:rg_policy(m) for m in MODES},flags={m:rg_flags(m) for m in MODES},e5_model_digest=e5model.digest(),attribution_rate=ATTRIBUTION_RATE,seed=SEED,load_s=LOAD_S,window_s=WINDOW_S,target=TARGET,levels=LEVELS,repeats=REPEATS,mixed=MIXED,unfixed_mixed=UNFIXED_MIXED,arms=ARMS,attribution=ATTRIBUTION,attribution_repeats=ATTRIBUTION_REPEATS,
                attribution_attempts=ATTRIBUTION_ATTEMPTS,expected={'%s|%s|%s'%(l,v,a):expected(l,v,a) for l in (False,True) for v in (False,True) for a in ARMS},valid=VALID,authorized_and_compliant=AUTHORIZED_AND_COMPLIANT,rows=rows())
def digest():return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
if __name__=='__main__':
    r=rows();print(len(r),'slots',digest())
