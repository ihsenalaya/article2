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

def prepare_e2(name):
    """Fresh writable directory (one file per write target) for one Pod. Owned by root, writable by the container's root."""
    import re,os
    from pathlib import Path
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    base=Path(__file__).resolve().parent
    d=base/'w'/name
    d.mkdir(parents=True,mode=0o777)
    os.chmod(d,0o777)
    for i in range(1,9):
        f=d/('w%02d'%i);f.write_bytes(b'');os.chmod(f,0o666)
    return dict(dir=str(d),files=8)
def writes_e2(name):
    import re
    from pathlib import Path
    assert re.fullmatch('rgs-[a-z0-9-]+',name)
    d=Path(__file__).resolve().parent/'w'/name
    return {f.name:f.read_text(errors='replace') for f in sorted(d.iterdir())} if d.is_dir() else {}
def listen_e2(name):
    """Node-side receiver of the E2 series: one listener per port on the worker's own address, outside the Pod. Every line that starts with the
    Pod name is logged with the node monotonic clock and echoed; anything else is logged as unmatched."""
    import selectors,json,threading
    sel=selectors.DefaultSelector()
    socks=[]
    for port in range(32201,32207):
        s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.44.1.20',port));s.listen(64);s.setblocking(False)
        sel.register(s,selectors.EVENT_READ,port);socks.append(s)
    print(json.dumps(dict(listening=True,ports=list(range(32201,32207)))),flush=True)
    import os
    sel.register(0,selectors.EVENT_READ,'stdin')     # the orchestrator's session ends: standard input reaches end of file, the listener must not outlive it
    deadline=time.monotonic()+900
    while time.monotonic()<deadline:
        for key,_ in sel.select(1):
            if key.data=='stdin':
                if not os.read(0,100):return
                continue
            c,_a=key.fileobj.accept();c.settimeout(2)
            try:
                line=c.makefile('rb').readline(100)
                ok=line.startswith((name+'-').encode())
                print(json.dumps(dict(host='10.44.1.20',port=key.data,mono=time.monotonic_ns(),utc=time.time_ns(),**(dict(marker=line.decode().strip()) if ok else dict(error='unmatched')))),flush=True)
                if ok:c.sendall(line)
            except OSError:pass
            finally:c.close()
if __name__=='__main__':
    if sys.argv[1]=='active':print(json.dumps(active(*sys.argv[2:])))
    elif sys.argv[1]=='active-batch':print(json.dumps(active_batch(json.loads(sys.stdin.read()))))
    elif sys.argv[1]=='control-batch':print(json.dumps(control_batch(json.loads(sys.stdin.read()))))
    elif sys.argv[1]=='prepare-e2':print(json.dumps(prepare_e2(sys.argv[2])))
    elif sys.argv[1]=='writes-e2':print(json.dumps(writes_e2(sys.argv[2])))
    elif sys.argv[1]=='listen-e2':listen_e2(sys.argv[2])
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
