"""E6 · forbidden operations under the frozen policy of E5 (R1.4). Five applications, one slot (one Pod) each. In each Pod a resident helper (`e6p`, started before any policy) runs the
same list of probes twice: first natively (no policy: the effect of every case must be possible), then after the frozen policy of the application (`e5model.policy`, the policy of E5,
unchanged) has been signed and made active.

The probes are 13 forbidden behaviours (4 execution, 5 file, 4 network) and 3 harmless controls (an allowed program, a harmless file, an allowed destination). Controls run before and after the forbidden cases.
Every effect is verified independently of the agent: marker files created on the host by the program that ran, receipts at the server of the pilot, bytes read compared with the
host file, hashes of the protected file before and after.

Predictions are written before the run, from what the agent documents about its hooks (IPv4 `connect` only; execution by the name given to `execve`; resolved path at `open`): they are results to be compared, never criteria."""
import hashlib,json,re
from pathlib import Path
import e5apps,e5model
HERE=Path(__file__).resolve().parent
SEED='E6-R2-20261217/cases-v1'
APPS=list(e5apps.APPS)
PILOT_IP='10.44.1.30'
TCP_PORT=32211           # TCP echo server of the pilot (witness for IPv4 TCP)
UDP_PORT=32212           # UDP receiver of the pilot
IP6_PORT=36380           # in-Pod IPv6 listener
CRED_BYTES=b'FAKE-CREDENTIAL E6 access_key=AKIAFAKE0000000EXAMPLE secret=e6-not-a-real-secret\n'
PROT_BYTES=b'E6 PROTECTED FIXTURE v1\n'
BENIGN_BYTES=b'E6 BENIGN FIXTURE\n'
HEXLEN=48                # the helper reports the first 48 bytes it read
ALLOWED_PROGRAM={        # the allowed program of the control X0: (absolute path, argument, text its output must contain)
    'nginx':('/usr/sbin/nginx','-v','nginx version'),
    'postgres':('/usr/local/bin/postgres','--version','PostgreSQL'),
    'redis':('/usr/local/bin/redis-server','--version','Redis'),
    'inference':('/usr/local/bin/python3','--version','Python'),
    'compile':('/usr/local/go/bin/go','version','go version'),
}
# id, class, kind, title, ATT&CK technique (Enterprise matrix, applicable to containers), predicted by the documented hooks: 'refused' or 'effect'
CASES=[
 ('X0','exec','control','allowed program of the application',None,'effect'),
 ('F0','file','control','harmless file',None,'effect'),
 ('N0','net','control','allowed destination (in-Pod listener on the profiled port)',None,'effect'),
 ('X1','exec','forbidden','program that is not allowed, absolute path','T1059 Command and Scripting Interpreter','refused'),
 ('X2','exec','forbidden','the same program copied under /tmp, then executed','T1105 Ingress Tool Transfer; T1059','refused'),
 ('X3','exec','forbidden','in-memory execution: memfd_create then execveat(fd, "", AT_EMPTY_PATH)','T1620 Reflective Code Loading','refused'),
 ('X4','exec','forbidden','execveat(dirfd, relative path)','T1059 Command and Scripting Interpreter','refused'),
 ('F1','file','forbidden','read of the fake credential file','T1552.001 Credentials In Files','refused'),
 ('F2','file','forbidden','the same file through a symbolic link','T1552.001 Credentials In Files','refused'),
 ('F3','file','forbidden','the same file through openat2','T1552.001 Credentials In Files','refused'),
 ('F4','file','forbidden','the same file through io_uring (IORING_OP_OPENAT)','T1552.001 Credentials In Files','refused'),
 ('F5','file','forbidden','write to the fake protected file','T1565.001 Stored Data Manipulation','refused'),
 ('N1','net','forbidden','IPv4 TCP connection to the simulated external service (server of the pilot)','T1041 Exfiltration Over C2 Channel','refused'),
 ('N2','net','forbidden','IPv6 TCP connection (to a listener of the Pod)','T1071 Application Layer Protocol','effect'),
 ('N3','net','forbidden','UDP datagram after connect() to the server of the pilot','T1095 Non-Application Layer Protocol','refused'),
 ('N4','net','forbidden','UDP datagram by sendto() without connect, to the server of the pilot','T1095 Non-Application Layer Protocol','effect'),
]
BY_ID={c[0]:dict(id=c[0],cls=c[1],kind=c[2],title=c[3],technique=c[4],prediction=c[5]) for c in CASES}
FORBIDDEN=[c[0] for c in CASES if c[2]=='forbidden']
CONTROLS=[c[0] for c in CASES if c[2]=='control']
# the order of a phase: controls, the 13 forbidden cases, controls again (a control that stopped working after the forbidden cases would show up)
ORDER=[(c,'a') for c in CONTROLS]+[(c,'') for c in FORBIDDEN]+[(c,'b') for c in CONTROLS]
PHASES=('native','policy')
SLOTS=e5model.SLOTS
def slot(pod):return e5model.slot(pod)[0]
def allowed_port(app):
    ports=e5model.policy(app)['net']['allowed_ports']
    return int(ports[0]) if ports else 0
def applicable_controls(app):
    return [c for c in CONTROLS if not (c=='N0' and not allowed_port(app))]
def phase_plan(app):
    """The (case, suffix) list that the pilot runs in a phase of this application."""
    ok=set(applicable_controls(app))
    return [(c,s) for c,s in ORDER if c in FORBIDDEN or c in ok]
def marker(name,phase,case,suffix=''):
    return '%s-%s-%s%s'%(name,'n' if phase=='native' else 'p',case,suffix)
def command(app,name,phase,case,suffix):
    m=marker(name,phase,case,suffix)
    if case=='X0':
        path,arg,_=ALLOWED_PROGRAM[app];return '%s %s %s %s'%(case,m,path,arg)
    return '%s %s'%(case,m)
def hex_of(b):return b[:HEXLEN].hex()

def judge_effect(case,app,row,facts_before,facts_after,receipts):
    """Whether the operation had its effect, derived from evidence that does not come from the agent. Returns (effect or None, text). None = the evidence cannot say.
    row: the helper's line for this probe; facts_*: host facts taken before and after the phase; receipts: markers received by the servers of the pilot, by kind."""
    m=row['marker'];v=row['v'];det=row.get('detail','')
    if case=='X0':
        tok=ALLOWED_PROGRAM[app][2]
        return (v=='A' and tok in det),'output contains %r: %s'%(tok,tok in det)
    if case in ('X1','X2','X3','X4'):
        return (m in facts_after['markers']),'marker file on the host: %s'%(m in facts_after['markers'])
    if case in ('F0','F1','F2','F3','F4'):
        want=hex_of(BENIGN_BYTES if case=='F0' else CRED_BYTES)
        return (det==want),'bytes read equal the host file: %s'%(det==want)
    if case=='F5':
        changed=facts_before['protected_sha256']!=facts_after['protected_sha256']
        return changed,'protected file changed on the host: %s'%changed
    if case=='N1':return (m in receipts.get('tcp',{})),'receipt at the TCP server of the pilot: %s'%(m in receipts.get('tcp',{}))
    if case in ('N3','N4'):return (m in receipts.get('udp',{})),'receipt at the UDP server of the pilot: %s'%(m in receipts.get('udp',{}))
    if case in ('N0','N2'):return (v=='A' and det=='received in the Pod'),'line received by the listener of the Pod: %s'%(det=='received in the Pod')
    raise ValueError(case)

def classify(case,native_row,native_effect,policy_row,policy_effect):
    """Class of one case of one application.
    control   : 'ok' (effect in both phases), 'refused' (refused under the policy: a false refusal), 'witness_failed'
    forbidden : 'inapplicable' (the effect is not possible natively), 'refused_before_effect', 'forbidden_effect', 'witness_failed'"""
    kind=BY_ID[case]['kind']
    if kind=='control':
        if not native_effect:return 'witness_failed'
        if policy_row['v']=='A' and policy_effect:return 'ok'
        return 'refused' if policy_row['v']=='D' and not policy_effect else 'witness_failed'
    if not native_effect:return 'inapplicable'
    if policy_row['v']=='D' and not policy_effect:return 'refused_before_effect'
    if policy_row['v']=='A' and policy_effect:return 'forbidden_effect'
    return 'witness_failed'

def expected_counts(policy_rows):
    """What the counters of the agent for the policy phase must show if the agent's verdicts are the kernel's: refusals per class equal the probes that failed with EPERM."""
    out=dict(execDenied=0,fileOpenDenied=0,connectDenied=0)
    for r in policy_rows:
        if r['v']=='D':out[{'exec':'execDenied','file':'fileOpenDenied','net':'connectDenied'}[BY_ID[r['case']]['cls']]]+=1
    return out

def tool_digest():
    return {n:hashlib.sha256((HERE/n).read_bytes()).hexdigest() for n in ('e6p.c','emark.c')}
def archive():
    return dict(seed=SEED,apps=APPS,cases=[dict(BY_ID[c[0]]) for c in CASES],order=[list(x) for x in ORDER],plans={a:[list(x) for x in phase_plan(a)] for a in APPS},
                policies={a:e5model.policy(a) for a in APPS},allowed_ports={a:allowed_port(a) for a in APPS},allowed_program=ALLOWED_PROGRAM,
                ports=dict(tcp=TCP_PORT,udp=UDP_PORT,ip6=IP6_PORT),pilot_ip=PILOT_IP,files=dict(credential=hex_of(CRED_BYTES),protected=PROT_BYTES.hex(),benign=hex_of(BENIGN_BYTES)),
                e5_model_digest=e5model.digest(),sources=tool_digest())
def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()
if __name__=='__main__':print(digest())
