"""E2 · mixed permissions. Universe of resources, seeded generator of policies and operations, and the independent oracle.

The oracle never reads a BPF map and shares no code with the agent. It is written from the documented semantics of the revision under test
(commit 5161f7c6, `ebpf-agent/internal/policy/policy.go` and `bpf/agent.bpf.c`), restricted to the paths that the revision implements:

  exec   decision for the absolute path given to execve: an explicit entry (allowed or denied) wins over the default action; a path listed both as
         allowed and as denied is denied (the loader writes denied entries last, so they replace allowed entries with the same key).
  file   the same rule for the absolute path of an opened file (read and write share the open hook).
  net    IPv4 TCP connect. Allowed CIDRs and denied CIDRs are /32 hosts. An allowed host with a list of ports gives one entry per port; with an empty
         list it gives one wildcard entry (port 0). A denied host gives one wildcard entry. For a destination (ip, port) the entry (ip, port) is
         consulted first, then the wildcard (ip, 0); an absent entry falls back to the default action. A host both allowed without ports and denied
         is denied (same key, the denied entry is written last).

Prefixes, glob patterns, networks wider than /32, IPv6 and UDP are not implemented by the revision: they are outside the generated policies and are
reported as not covered, never as passed."""
import hashlib,json,random

SEED='E2-R1-20261217/policies-v1'
POLICIES=200
OPS=50
EXEC=['/rgr/x/e%02d'%i for i in range(1,17)]
READ=['/rgr/f/f%02d'%i for i in range(1,17)]
WRITE=['/rgr/w/w%02d'%i for i in range(1,9)]
FILES=READ+WRITE
HOSTS=('10.44.1.30','10.44.1.20')       # pilot (external server 1) and the worker node (external server 2, outside the Pod)
PORTS=tuple(range(32201,32207))
CLASSES=('exec','read','write','connect')

def stream(index):
    return random.Random(int.from_bytes(hashlib.sha256((SEED+'/%d'%index).encode()).digest()[:8],'big'))

def subset(rng,items,lo,hi):
    return sorted(rng.sample(items,rng.randint(lo,min(hi,len(items)))))

def policy(index):
    """Policy request of policy `index` (1-based), in the fields of the decision."""
    rng=stream(index)
    def paths(universe,cap):
        allowed=subset(rng,universe,0,cap)
        denied=[p for p in subset(rng,universe,0,cap) if p not in allowed]
        if rng.random()<0.3 and allowed:denied=sorted(set(denied)|set(rng.sample(allowed,1)))   # same path allowed and denied
        return rng.choice(('allow','deny')),allowed,denied
    ed,ea,edn=paths(EXEC,6)
    fd,fa,fdn=paths(FILES,8)
    nd=rng.choice(('allow','deny'))
    na=subset(rng,list(HOSTS),0,2)
    ports=[] if rng.random()<0.5 else subset(rng,list(PORTS),1,3)
    ndn=[h for h in subset(rng,list(HOSTS),0,1) if h not in na]
    if rng.random()<0.3 and na:ndn=sorted(set(ndn)|{rng.choice(na)})                             # same host allowed and denied
    return dict(index=index,exec=dict(default=ed,allowed=ea,denied=edn),file=dict(default=fd,allowed=fa,denied=fdn),
                net=dict(default=nd,allowed_cidrs=na,allowed_ports=ports,denied_cidrs=ndn))

def operations(index,pol=None):
    """The 50 operations of policy `index`: 14 exec, 14 read, 8 write, 14 connect, in a seeded order. Each operation draws its target from the
    explicitly allowed entries, the explicitly denied entries or the unlisted ones, so that every rule type and the default are reached."""
    pol=pol or policy(index)
    rng=stream(index+100000)
    def pick(universe,allowed,denied):
        allowed=[p for p in allowed if p in universe];denied=[p for p in denied if p in universe]   # a read target is never a write target (other mount)
        kind=rng.choice(('allowed','denied','unlisted','allowed','unlisted'))
        pool={'allowed':allowed,'denied':denied,'unlisted':[p for p in universe if p not in allowed and p not in denied]}[kind] or universe
        return rng.choice(pool)
    ops=[]
    for _ in range(14):ops.append(dict(cls='exec',target=pick(EXEC,pol['exec']['allowed'],pol['exec']['denied'])))
    for _ in range(14):ops.append(dict(cls='read',target=pick(READ,pol['file']['allowed'],pol['file']['denied'])))
    for _ in range(8):ops.append(dict(cls='write',target=pick(WRITE,pol['file']['allowed'],pol['file']['denied'])))
    n=pol['net']
    for _ in range(14):
        host=rng.choice(list(HOSTS))
        if rng.random()<0.6 and n['allowed_ports']:port=rng.choice(n['allowed_ports'])
        else:port=rng.choice(PORTS)
        ops.append(dict(cls='connect',host=host,port=port,target='%s:%d'%(host,port)))
    rng.shuffle(ops)
    for i,o in enumerate(ops):o['i']=i
    assert len(ops)==OPS
    return ops

def decide(pol,op):
    """Expected verdict and the retained rule: returns (allow, rule) with rule in {'allow-entry','deny-entry','default'}."""
    if op['cls']=='exec':side=pol['exec']
    elif op['cls'] in ('read','write'):side=pol['file']
    else:return decide_net(pol['net'],op['host'],op['port'])
    t=op['target']
    if t in side['denied']:return False,'deny-entry'
    if t in side['allowed']:return True,'allow-entry'
    return side['default']=='allow','default'

def decide_net(n,host,port):
    allowed,denied=host in n['allowed_cidrs'],host in n['denied_cidrs']
    ports=n['allowed_ports']
    # entries of this host: exact (host, p) allow for every allowed port, wildcard allow if no port list, wildcard deny if denied
    exact=(host,port) if allowed and ports and port in ports else None
    if exact:return True,'allow-entry'
    if denied:return False,'deny-entry'
    if allowed and not ports:return True,'allow-entry'
    return n['default']=='allow','default'

def expected(index):
    pol=policy(index);ops=operations(index,pol)
    return pol,[dict(o,allow=decide(pol,o)[0],rule=decide(pol,o)[1]) for o in ops]

def flags(pol):
    """Command-line flags of the decision minting tool for this policy (mode enforce)."""
    e,f,n=pol['exec'],pol['file'],pol['net']
    out=['--exec-enforcement-mode=enforce','--exec-default-action='+e['default'],'--file-default-action='+f['default'],'--network-default-action='+n['default']]
    for flag,values in (('--exec-allowed-paths',e['allowed']),('--exec-denied-paths',e['denied']),('--file-allowed-paths',f['allowed']),('--file-denied-paths',f['denied']),
                        ('--network-allowed-cidrs',n['allowed_cidrs']),('--network-denied-cidrs',n['denied_cidrs']),('--network-allowed-ports',[str(p) for p in n['allowed_ports']])):
        if values:out.append(flag+'='+','.join(values))
    return out

def file_content(path):
    """The content of a read target: 32 bytes naming the file, so that bytes read prove which file was opened."""
    tag=path.rsplit('/',1)[1]
    return (tag+' '+hashlib.sha256(path.encode()).hexdigest())[:32].encode()

def archive():
    """All policies and operations with their expected verdicts, for the archive of the series."""
    return [dict(policy=policy(i),operations=expected(i)[1]) for i in range(1,POLICIES+1)]

def digest():
    return hashlib.sha256(json.dumps(archive(),sort_keys=True,separators=(',',':')).encode()).hexdigest()

if __name__=='__main__':
    import collections,sys
    c=collections.Counter()
    for i in range(1,POLICIES+1):
        for o in expected(i)[1]:c[(o['cls'],o['allow'],o['rule'])]+=1
    for k in sorted(c):print(k,c[k])
    print('operations',sum(c.values()),'digest',digest())
