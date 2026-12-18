"""Read only RuntimeGuard maps linked to the active LSM programs."""
import json,subprocess as sp,sys,time,socket
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

def read(*args):
    return json.loads(sp.check_output(['/usr/sbin/bpftool','-j',*args]))

def snapshot(ids,tolerant=False):
    t=time.monotonic_ns()
    links=[x for x in read('link','show') if x.get('attach_type')=='lsm_mac']
    live={x['prog_id'] for x in links}
    hooks={'lsm_exec','lsm_file_open','lsm_connect'}
    progs=[x for x in read('prog','show') if x['id'] in live and x.get('name') in hooks]
    assert len(progs)==3 and {p['name'] for p in progs}==hooks
    linked={i for p in progs for i in p['map_ids']}
    names=['exec_rules','file_rules','net_rules','cgroup_configs']
    maps={m['name']:m['id'] for m in read('map','show') if m['id'] in linked and m.get('name') in names}
    assert set(maps)==set(names)
    # Bound the union of all read intervals, including scheduling and joins.
    with ThreadPoolExecutor(max_workers=5) as pool:
        dumps={name:pool.submit(read,'map','dump','id',str(maps[name])) for name in names[:-1]}
        configs={i:pool.submit(read,'map','lookup','id',str(maps[names[-1]]),'key','hex',
                               *int(i).to_bytes(8,'little').hex(' ').split()) for i in ids}
        data={name:future.result() for name,future in dumps.items()}
        if tolerant:
            data['configs']={};data['config_errors']={}
            for i,future in configs.items():
                try:data['configs'][i]=future.result()
                except sp.CalledProcessError as e:data['config_errors'][i]=e.returncode
        else:data['configs']={i:future.result() for i,future in configs.items()}
    if not ids:
        data['all_configs']=read('map','dump','id',str(maps['cgroup_configs']))
    return dict(start=t,end=time.monotonic_ns(),maps=maps,data=data,
                hooks={p['name']:p['id'] for p in progs},boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())


def locate(uid,container,trial):
    import re
    assert re.fullmatch('[a-f0-9-]{36}',uid) and re.fullmatch('[a-f0-9]{64}',container)
    assert re.fullmatch('[a-f0-9]{32}',trial)
    # Other Pods start and end during the walk, so a directory may vanish between listing and descent.
    for attempt in range(6):
        try:
            dirs=list(Path('/sys/fs/cgroup/kubepods.slice').rglob('cri-containerd-'+container+'.scope'));break
        except FileNotFoundError:
            if attempt==5:raise
            time.sleep(0.02)
    if len(dirs)!=1:return None
    d=dirs[0]
    assert d.parent.name.endswith('pod'+uid.replace('-','_')+'.slice')
    try:
        pids=(d/'cgroup.procs').read_text().split()
        if len(pids)!=1:return None
        pid=int(pids[0]);f=Path('/proc')/str(pid)
        if (f/'comm').read_text().strip()!='probe':return None
        assert ('RG_S_TRIAL='+trial).encode() in (f/'environ').read_bytes().split(bytes([0]))
        assert (f/'cgroup').read_text().strip()=='0::'+str(d)[len('/sys/fs/cgroup'):]
        threads={}
        for t in (f/'task').iterdir():
            try:
                line=next(l for l in (t/'status').read_text().splitlines() if l.startswith('NSpid:'))
                threads[int(t.name)]=int(line.split()[-1])
            except (FileNotFoundError,ProcessLookupError):continue
        return dict(node=socket.gethostname(),boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),uid=uid,trial=trial,container=container,name='probe',pid=pid,tids=sorted(threads),ns=threads,start_ticks=(f/'stat').read_text().split()[21],leaf=d.stat().st_ino,mono=time.monotonic_ns(),utc=time.time_ns())
    except (FileNotFoundError,ProcessLookupError):return None
def active(uid,container,trial):
    before=locate(uid,container,trial)
    if not before:return dict(error='probe_not_live')
    snap=snapshot([str(before['leaf'])])
    after=locate(uid,container,trial)
    return dict(before=before,after=after,maps=snap)
def active_batch(items):
    """One map read for many Pods. items: [[uid,container,trial],...]. Each result carries its own before/after."""
    def attempt(uid,container,trial):
        try:return locate(uid,container,trial)
        except (FileNotFoundError,ProcessLookupError):return None
    before={uid:attempt(uid,container,trial) for uid,container,trial in items}
    live=[b['leaf'] for b in before.values() if b]
    snap=snapshot([str(i) for i in live],tolerant=True) if live else None
    out={}
    for uid,container,trial in items:
        b=before[uid]
        if not b:out[uid]=dict(error='probe_not_live')
        elif str(b['leaf']) in snap['data']['config_errors']:out[uid]=dict(error='config_unreadable')
        else:out[uid]=dict(before=b,after=attempt(uid,container,trial))
    return dict(maps=snap,items=out)
def control_batch(items):
    """Authorized-witness connections for many markers. items: [[port,marker],...]."""
    out=[]
    for port,marker in items:
        t=time.monotonic_ns()
        with socket.create_connection(('10.44.1.30',int(port)),timeout=2) as c:
            msg=(marker+'\n').encode()
            c.sendall(msg)
            assert c.makefile('rb').readline()==msg
        out.append(dict(start=t,end=time.monotonic_ns(),marker=marker,port=int(port)))
    return out
def agentlog(seconds):
    """Lines of the agent container log of the last `seconds`, read from every CRI log file of the node (current and rotated, plain or gzip).
    `kubectl logs` reads only the current file, so a kubelet rotation in the middle of a start would drop its first lines."""
    import calendar,glob,gzip,os
    cutoff=time.time()-seconds
    root=os.environ.get('RG_PODLOG_ROOT','/var/log/pods')   # overridden only by the offline test
    files=sorted(glob.glob(root+'/runtime-guard-agent-system_runtime-guard-agent-a-*/*/*.log*'),key=os.path.getmtime)
    rows=[]
    for f in files:
        with (gzip.open(f,'rt',errors='replace') if f.endswith('.gz') else open(f,errors='replace')) as fh:
            for line in fh:
                ts,_,rest=line.rstrip('\n').partition(' ')
                parts=rest.split(' ',2)
                if len(parts)<3 or len(ts)<20:continue
                try:epoch=calendar.timegm(time.strptime(ts[:19],'%Y-%m-%dT%H:%M:%S'))
                except ValueError:continue
                if epoch+1>=cutoff:rows.append((ts[:19]+'.'+ts[20:].rstrip('Z').ljust(9,'0'),parts[2]))
    rows.sort(key=lambda r:r[0])
    return '\n'.join(r[1] for r in rows)+'\n'

def prepare_v22(name):
    """Fresh writable directory for one Pod: the two files that the hard-link and rename variants start from, and the mount point."""
    import re,os
    from pathlib import Path
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    base=Path(__file__).resolve().parent
    d=base/'w'/name
    d.mkdir(parents=True,mode=0o777)
    os.chmod(d,0o777)
    for f in ('src-link','src-ren'):
        (d/f).write_bytes(b'');os.chmod(d/f,0o666)
    (d/'mnt').mkdir();os.chmod(d/'mnt',0o777)
    return dict(dir=str(d))
def writes_v22(name):
    """State of the writable directory when the Pod ends: every entry with its link count (a residual link or a moved file is visible)."""
    import re,os
    from pathlib import Path
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    d=Path(__file__).resolve().parent/'w'/name
    return {f.name:dict(nlink=f.stat().st_nlink,size=f.stat().st_size,dir=f.is_dir()) for f in sorted(d.iterdir())} if d.is_dir() else {}
def facts(prefix,reset=False):
    """Host side facts of E6, read as root: the marker files of this Pod (created by the witness program when it runs), the hash and content of the protected file, the hash of the credential file.
    With reset=True the protected file is first restored to its pristine content."""
    import re,os,hashlib,shutil
    from pathlib import Path
    assert re.fullmatch('rgs-[a-z0-9-]+',prefix)
    base=Path(__file__).resolve().parent
    c=base/'c'
    if reset:
        shutil.copyfile(base/'protected.orig',c/'protected');os.chmod(c/'protected',0o666)
    names=sorted(f.name for f in (base/'m').iterdir() if f.name.startswith(prefix))
    prot=(c/'protected').read_bytes();cred=(c/'credentials').read_bytes()
    return dict(markers=names,protected_sha256=hashlib.sha256(prot).hexdigest(),protected_hex=prot.hex(),credentials_sha256=hashlib.sha256(cred).hexdigest(),
                credentials_mode=oct((c/'credentials').stat().st_mode&0o777),utc=time.time_ns(),mono=time.monotonic_ns())
def bpf():
    """Inventory of the loaded BPF programs (bpftool) and of the pinned objects: proof of which tool has programs in the kernel."""
    import subprocess as sp,os
    out=sp.run(['bpftool','-j','prog','list'],capture_output=True)
    rows=json.loads(out.stdout) if out.returncode==0 and out.stdout.strip() else []
    kinds={}
    for r in rows:kinds[r.get('type','?')]=kinds.get(r.get('type','?'),0)+1
    named=[dict(id=r['id'],type=r.get('type'),name=r.get('name','')) for r in rows if r.get('type') in ('lsm','kprobe','tracepoint','raw_tracepoint','tracing','ext','perf_event')]
    pins=sorted(os.listdir('/sys/fs/bpf')) if os.path.isdir('/sys/fs/bpf') else []
    return dict(rc=out.returncode,count=len(rows),types=kinds,named=named,pins=pins,err=out.stderr.decode('utf8','replace')[:200],lsm=open('/sys/kernel/security/lsm').read().strip(),boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
def counters():
    """Node-wide event counters of the RuntimeGuard agent (per-CPU array `event_counters`, summed over the CPUs): Generated, Emitted, Dropped, LsmHookEntered."""
    maps=[x for x in read('map','show') if x.get('name')=='event_counters']
    assert len(maps)==1,'event_counters map not found exactly once'
    names={0:'generated',1:'emitted',2:'dropped',3:'lsm_hook_entered'}
    out={v:None for v in names.values()}
    def num(x):
        if isinstance(x,list):return int.from_bytes(bytes(num(b) for b in x),'little')     # without BTF bpftool prints the raw bytes (little endian)
        return int(x,0) if isinstance(x,str) else int(x)
    for e in read('map','dump','id',str(maps[0]['id'])):
        f=e.get('formatted',e)
        key=num(f['key'])
        if key in names:out[names[key]]=sum(num(v['value']) for v in f['values'])
    assert out['generated'] is not None and out['emitted'] is not None and out['dropped'] is not None,'counter missing'
    return dict(out,mono=time.monotonic_ns(),utc=time.time_ns(),boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
def cpu(uids):
    """Host CPU time (jiffies) and, per Pod UID, the Pod cgroup's CPU time and memory: the cost of a tool is read at the cgroup of its own Pods."""
    import re,os
    for u in uids:assert re.fullmatch('[a-f0-9-]{36}',u)
    line=open('/proc/stat').readline().split()[1:]
    mem={l.split(':')[0]:int(l.split()[1]) for l in open('/proc/meminfo') if l.split(':')[0] in ('MemTotal','MemAvailable')}
    out=dict(mono=time.monotonic_ns(),utc=time.time_ns(),jiffies=[int(x) for x in line],clk_tck=os.sysconf('SC_CLK_TCK'),mem_kb=mem,pods={})
    root='/sys/fs/cgroup'
    for u in uids:
        key=u.replace('-','_')
        found=None
        for dp,dn,_ in os.walk(root+'/kubepods.slice'):
            for d in dn:
                if d.endswith('pod'+key+'.slice'):found=dp+'/'+d;break
            if found:break
        if not found:out['pods'][u]=None;continue
        st=dict(l.split() for l in open(found+'/cpu.stat'))
        out['pods'][u]=dict(usage_usec=int(st['usage_usec']),user_usec=int(st['user_usec']),system_usec=int(st['system_usec']),mem=int(open(found+'/memory.current').read()),
                            procs=len(open(found+'/cgroup.procs').read().split()))
    return out

def pod_cgroup(uid):
    """Directory of the Pod's cgroup (kubepods.slice/.../pod<uid>.slice) or None."""
    import re,os
    assert re.fullmatch('[a-f0-9-]{36}',uid)
    key=uid.replace('-','_')
    for dp,dn,_ in os.walk('/sys/fs/cgroup/kubepods.slice'):
        for d in dn:
            if d.endswith('pod'+key+'.slice'):return dp+'/'+d
    return None
def cgroup_ids(top):
    """Ids (inode numbers) of the cgroup directory `top` and of every cgroup below it, with their path relative to `top`."""
    import os
    out={os.stat(top).st_ino:'.'}
    for dp,dn,_ in os.walk(top):
        for d in dn:out[os.stat(dp+'/'+d).st_ino]=os.path.relpath(dp+'/'+d,top)
    return out
def gate(action,name):
    """The gate file of the wrapper (host directory shared with the Pod). It is created here, by the host, for the trigger that comes from outside the measured cgroup."""
    import os,re
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    path=Path(__file__).resolve().parent/'g'/name
    if action=='create':
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o666);os.close(fd)
        return dict(created=True,mono=time.monotonic_ns(),utc=time.time_ns(),pid=os.getpid(),cgroup=open('/proc/self/cgroup').read().strip())
    assert action=='remove'
    existed=path.exists()
    if existed:path.unlink()
    return dict(removed=existed,mono=time.monotonic_ns(),utc=time.time_ns())
TRACE_STATE='trace-state.json'
TRACE_EVENTS=('syscalls:sys_enter_openat','syscalls:sys_enter_openat2','syscalls:sys_enter_open')
def trace(action,arg=None):
    """Independent record of the file-open system calls of the node (perf record on the three `open` tracepoints, clock CLOCK_MONOTONIC, one cgroup per sample): pid, thread name, cgroup and time of every open of
    the Pod; marks delimit the phases of the test. The kernel gives the pointer of the path, not its text: the record says who opens and when, not which file. A few opens of this process right after the start
    prove that the record was running."""
    import os,re,subprocess as sp2,signal as sg
    here=Path(__file__).resolve().parent
    state=here/TRACE_STATE
    data=here/'trace.data'
    if action=='start':
        top=pod_cgroup(arg);assert top,'pod cgroup not found'
        version=sp2.run(['perf','--version'],capture_output=True,text=True).stdout.strip()
        assert version,'perf not available'
        if data.exists():data.unlink()
        cmd=['perf','record','-q','-a','-k','mono','--all-cgroups']
        for e in TRACE_EVENTS:cmd+=['-e',e]
        p=sp2.Popen(cmd+['-o',str(data)],stdout=sp2.DEVNULL,stderr=sp2.PIPE,start_new_session=True)
        time.sleep(1.5)
        if p.poll() is not None:raise RuntimeError('perf record exited: '+p.stderr.read().decode()[-300:])
        marks=[]
        for _ in range(3):                         # opens of this process: they must appear in the record
            t0=time.monotonic_ns();fd=os.open('/etc/hostname',os.O_RDONLY);os.close(fd);marks.append((t0,time.monotonic_ns()));time.sleep(0.05)
        state.write_text(json.dumps(dict(pid=p.pid,self_pid=os.getpid(),version=version,uid=arg,top=top,marks=[],ready=marks,start=time.monotonic_ns())))
        return dict(started=True,pid=p.pid,version=version)
    st=json.loads(state.read_text())
    if action=='mark':
        st['marks'].append(dict(name=arg,mono=time.monotonic_ns()));state.write_text(json.dumps(st));return dict(marked=arg)
    assert action=='stop'
    time.sleep(0.5)
    os.killpg(st['pid'],sg.SIGINT)
    for _ in range(100):
        try:os.kill(st['pid'],0);time.sleep(0.1)
        except OSError:break
    txt=sp2.run(['perf','script','-i',str(data),'-F','comm,pid,tid,time,event,cgroup'],capture_output=True,text=True,errors='replace').stdout
    key=re.escape(Path(st['top']).name)
    pat=re.compile(r'^\s*(.+?)\s+(\d+)/(\d+)\s+(\d+)\.(\d+):\s+syscalls:sys_enter_(\w+):\s*(\S*)\s*$')
    rows=[];total=0;other=0;bad=0;ready=0
    for line in txt.splitlines():
        m=pat.match(line)
        if not m:bad+=1;continue
        total+=1
        comm,pid,tid,sec,frac,ev,cg=m.groups()
        t=int(sec)*10**9+int((frac+'000000000')[:9])
        if int(pid)==st['self_pid']:ready+=1
        if re.search(key,cg):rows.append(dict(t=t,pid=int(pid),tid=int(tid),comm=comm,sc=ev,cg=cg))
        else:other+=1
    data.unlink()
    return dict(rows=rows,meta=dict(version=st['version'],uid=st['uid'],top=st['top'],marks=st['marks'],ready_marks=st['ready'],ready_seen=ready,start=st['start'],end=time.monotonic_ns(),
                                    unparsed_lines=bad,node_rows=total,other_rows=other,pod_rows=len(rows)))
if __name__=='__main__':
    if sys.argv[1]=='active':print(json.dumps(active(*sys.argv[2:])))
    elif sys.argv[1]=='active-batch':print(json.dumps(active_batch(json.loads(sys.stdin.read()))))
    elif sys.argv[1]=='control-batch':print(json.dumps(control_batch(json.loads(sys.stdin.read()))))
    elif sys.argv[1]=='prepare-v22':print(json.dumps(prepare_v22(sys.argv[2])))
    elif sys.argv[1]=='writes-v22':print(json.dumps(writes_v22(sys.argv[2])))
    elif sys.argv[1]=='facts':print(json.dumps(facts(sys.argv[2],len(sys.argv)>3 and sys.argv[3]=='reset')))
    elif sys.argv[1]=='bpf':print(json.dumps(bpf()))
    elif sys.argv[1]=='counters':print(json.dumps(counters()))
    elif sys.argv[1]=='gate':print(json.dumps(gate(sys.argv[2],sys.argv[3])))
    elif sys.argv[1]=='trace':print(json.dumps(trace(sys.argv[2],sys.argv[3] if len(sys.argv)>3 else None)))
    elif sys.argv[1]=='cpu':print(json.dumps(cpu(sys.argv[2:])))
    elif sys.argv[1]=='agentlog':sys.stdout.write(agentlog(int(sys.argv[2])))
    elif sys.argv[1]=='control':
        t=time.monotonic_ns()
        with socket.create_connection(('10.44.1.30',int(sys.argv[2])),timeout=2) as c:
            msg=(sys.argv[3]+'\n').encode()
            c.sendall(msg)
            assert c.makefile('rb').readline()==msg
        print(json.dumps(dict(start=t,end=time.monotonic_ns(),marker=sys.argv[3])))
    else:
        print(json.dumps(snapshot(sys.argv[2:])))
