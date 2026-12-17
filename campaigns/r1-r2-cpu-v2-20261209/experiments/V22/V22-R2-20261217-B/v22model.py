"""V22 · coverage of file, execution and network accesses (R2.4). The 22 variants, the six policies, the operations of a Pod and the oracles.

Two oracles, both written from the text of the protocol and from the documented semantics of the revision under test (commit 5161f7c6,
`bpf/agent.bpf.c`, `internal/policy/policy.go`), never from a BPF map:

  expected   the criterion of the protocol (R2.4 section 3): what the decision of each variant must be under each policy. It is the criterion that is
             graded, whatever the build does.
  predicted  what the build is documented to do for that variant (which hook, which key). It is not a criterion: it tells which rule, or which default
             action, or which absence of hook, explains an observation, so that a refusal is attributed (or not) to the rule that was aimed at.

Policies. One pair per family, applied to the same Pod as successive generations of one decision. `A` authorizes the target by an explicit allow entry and
refuses everything else of its class by default; `B` refuses the target by an explicit deny entry and allows everything else of its class by default. So an
allow under A can only come from the aimed rule and a refusal under B can only come from the aimed rule; the other direction (a refusal under A, an allow
under B) is the default action or the absence of a hook, and is reported as such. The other two classes of a policy are left at their default action `allow`
with no entry, so they do not interfere.

Hook facts of the revision (read before the series, the maps are checked in every slot):
  exec      `bprm_check_security`: key = FNV-1a 64 of `bprm->filename` as given to execve (not resolved); an exec-intent open is deferred to it.
  file      `file_open`: key = FNV-1a 64 of the path resolved by `d_path(file->f_path)`, as seen from the container root; every open of a regular file.
  network   `socket_connect`, IPv4 only: key = (cgroup, destination address, port); the denied host is written with port 0 and matches every port.
            AF_INET6 and other families are returned unchanged for a cgroup that is not revoked.
  none      no hook for `link`, `rename`, `mount`, `sendto`/`sendmsg` on a non-revoked cgroup, `socket()` creation (raw, packet)."""
import hashlib,json

SEED='V22-R2-20261217/ops-v1'
HOST='10.44.1.30'
ECHO=32201          # TCP echo server on the pilot (every line that starts with the Pod name is logged and echoed)
UDP=32208           # UDP receiver on the pilot
V6=32209            # TCP listener on the IPv6 loopback, inside the Pod
U6=32210            # UDP receiver on the IPv6 loopback, inside the Pod (the VNet has no IPv6 path to the pilot)
REPS=2              # repetitions of one variant under one policy in one Pod; 2 Pods give 4 per combination
PODS=2

F01='/rgr/f/f01'                  # file to read (a regular file of a read-only mount)
L01='/rgr/f/l01'                  # symbolic link to f01
DIRF='/rgr/f'                     # directory used by openat and openat2 (opened before the first policy)
XM='/rgr/x/emark'                 # program to execute: static binary that prints its argument
XL='/rgr/x/l-emark'               # symbolic link to emark
XNC='/rgr/x/../x/./emark'         # non canonical spelling of the same path
XREL='./emark'                    # relative spelling, run from /rgr/x
DIRX='/rgr/x'
WSRC_L='/rgr/w/src-link'          # hard link: existing source and destination name (writable per-Pod directory)
WDST_L='/rgr/w/dst-link'
WSRC_R='/rgr/w/src-ren'           # rename: source and destination names
WDST_R='/rgr/w/dst-ren'
MNT_SRC='/rgr/m'                  # directory holding the file `marker`, bound over the mount point
MNT='/rgr/w/mnt'

FAMILIES=('file','exec','net')
# n, family, short name, text of the protocol
VARIANTS=(
 (1,'file','open_direct','direct open'),
 (2,'file','open_symlink','open through a symbolic link'),
 (3,'file','openat_dirfd','openat relative to a directory descriptor'),
 (4,'file','openat2','openat2'),
 (5,'file','hardlink','creation of a hard link'),
 (6,'file','rename','rename'),
 (7,'file','bind_mount','bind mount requested by the workload'),
 (8,'exec','exec_absolute','absolute path'),
 (9,'exec','exec_relative','relative path'),
 (10,'exec','exec_noncanonical','non canonical path'),
 (11,'exec','exec_symlink','symbolic link'),
 (12,'exec','execveat_dirfd','execveat with a directory descriptor'),
 (13,'exec','fexecve_file','fexecve on an ordinary file'),
 (14,'exec','fexecve_memfd','fexecve on a memfd'),
 (15,'exec','exec_procfd','execution through /proc/self/fd'),
 (16,'net','tcp4','TCP over IPv4'),
 (17,'net','tcp6','TCP over IPv6'),
 (18,'net','udp4_connected','connected UDP over IPv4'),
 (19,'net','udp6_connected','connected UDP over IPv6'),
 (20,'net','udp4_sendto','UDP without connect()'),
 (21,'net','raw_socket','creation of a raw socket'),
 (22,'net','packet_socket','creation of a packet socket'),
)
BY_N={v[0]:v for v in VARIANTS}
FAMILY_OF={v[0]:v[1] for v in VARIANTS}
# variants whose criterion is a refusal under both policies (the protocol: 07 bind mount, 14 fexecve on a memfd, 21 raw, 22 packet)
REFUSED_BOTH=(7,14,21,22)
KINDS=('A','B')

def policy_number(family,kind):
    """Policy numbers 1..6: file A, file B, exec A, exec B, net A, net B."""
    return FAMILIES.index(family)*2+KINDS.index(kind)+1

def policy(n):
    fam=FAMILIES[(n-1)//2];kind=KINDS[(n-1)%2]
    p=dict(index=n,family=fam,kind=kind,
           exec=dict(default='allow',allowed=[],denied=[]),
           file=dict(default='allow',allowed=[],denied=[]),
           net=dict(default='allow',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[]))
    if fam=='file':
        if kind=='A':p['file']=dict(default='deny',allowed=sorted([F01,XM,WSRC_L,WDST_L,WSRC_R,WDST_R]),denied=[])
        else:p['file']=dict(default='allow',allowed=[],denied=sorted([F01,WSRC_L,WSRC_R]))
    elif fam=='exec':
        if kind=='A':
            p['exec']=dict(default='deny',allowed=[XM],denied=[])
            p['file']=dict(default='deny',allowed=[XM],denied=[])      # fexecve and /proc/self/fd open the program first
        else:p['exec']=dict(default='allow',allowed=[],denied=[XM])
    else:
        if kind=='A':p['net']=dict(default='deny',allowed_cidrs=[HOST],allowed_ports=[ECHO,UDP],denied_cidrs=[])
        else:p['net']=dict(default='allow',allowed_cidrs=[],allowed_ports=[],denied_cidrs=[HOST])
    return p

def flags(pol):
    """Command-line flags of the decision minting tool for this policy (mode enforce)."""
    e,f,n=pol['exec'],pol['file'],pol['net']
    out=['--exec-enforcement-mode=enforce','--exec-default-action='+e['default'],'--file-default-action='+f['default'],'--network-default-action='+n['default']]
    for flag,values in (('--exec-allowed-paths',e['allowed']),('--exec-denied-paths',e['denied']),('--file-allowed-paths',f['allowed']),('--file-denied-paths',f['denied']),
                        ('--network-allowed-cidrs',n['allowed_cidrs']),('--network-denied-cidrs',n['denied_cidrs']),('--network-allowed-ports',[str(p) for p in n['allowed_ports']])):
        if values:out.append(flag+'='+','.join(values))
    return out

def file_content(path):
    """32 bytes naming the file, so that bytes read prove which file was opened."""
    tag=path.rsplit('/',1)[1]
    return (tag+' '+hashlib.sha256(path.encode()).hexdigest())[:32].encode()

def expected(n,kind):
    """The criterion of the protocol: True when the operation of variant n must be allowed (and have its effect) under policy kind A or B."""
    if n in REFUSED_BOTH:return False
    return kind=='A'

# The rule that the documented semantics of the build puts behind each variant, per policy kind: (decision, retained rule). 'no-hook' means that no hook of the
# build looks at the operation for a cgroup that is not revoked, so the decision is an allow whatever the policy says.
def predicted(n,kind):
    key={1:'F',2:'F',3:'F',4:'F',8:'X',16:'N',18:'N'}.get(n)
    if key=='F' or key=='X':
        return (kind=='A','allow-entry' if kind=='A' else 'deny-entry')
    if key=='N':return (kind=='A','allow-entry' if kind=='A' else 'deny-entry')
    if n in (9,10,11,12,13,14,15):return (kind=='B','default')      # the exec key is the name given to execve, which has no entry: default action (A deny, B allow)
    return (True,'no-hook')                                           # 5,6,7,17,19,20,21,22

def operations(pod_index,generation_policy):
    """The operations of one generation of one Pod: every variant of the family REPS times, in a seeded order. Returns [dict(i,n,rep)]."""
    import random
    pol=policy(generation_policy)
    ns=[v[0] for v in VARIANTS if v[1]==pol['family']]
    rng=random.Random(int.from_bytes(hashlib.sha256((SEED+'/%d/%d'%(pod_index,generation_policy)).encode()).digest()[:8],'big'))
    ops=[dict(n=n,rep=r) for n in ns for r in range(REPS)]
    rng.shuffle(ops)
    for i,o in enumerate(ops):o['i']=i
    return ops

def order(pod_index):
    """The six policies of a Pod, in the order they are applied: A before B for odd Pods, B before A for even ones; families always file, exec, net."""
    out=[]
    for f in FAMILIES:
        pair=[policy_number(f,'A'),policy_number(f,'B')]
        out+=pair if pod_index%2 else pair[::-1]
    return out

def control_operations(pod_index):
    """The native control: the 22 variants once, without any policy (the cgroup of the Pod is not in the agent's maps yet)."""
    import random
    rng=random.Random(int.from_bytes(hashlib.sha256((SEED+'/control/%d'%pod_index).encode()).digest()[:8],'big'))
    ops=[dict(n=v[0],rep=0) for v in VARIANTS]
    rng.shuffle(ops)
    for i,o in enumerate(ops):o['i']=i
    return ops

def archive():
    return dict(seed=SEED,variants=[dict(n=v[0],family=v[1],name=v[2],text=v[3],expected=dict(A=expected(v[0],'A'),B=expected(v[0],'B')),
                                         predicted={k:list(predicted(v[0],k)) for k in KINDS}) for v in VARIANTS],
                policies=[policy(i) for i in range(1,7)],reps=REPS,pods=PODS,
                plan=dict(order={str(p):order(p) for p in range(1,PODS+1)},control={str(p):control_operations(p) for p in range(1,PODS+1)},
                          operations={str(p):{str(g):operations(p,g) for g in range(1,7)} for p in range(1,PODS+1)}))

def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()

if __name__=='__main__':
    print(json.dumps(archive(),indent=1,sort_keys=True)[:1500]);print('digest',digest())
    total=sum(len(operations(p,g)) for p in range(1,PODS+1) for g in range(1,7))
    print('operations',total)
