"""Read the baseline and run the fixed F1 binary under a time limit."""
import hashlib,json,os,platform,re,shutil,subprocess as sp,sys,time
from pathlib import Path
base=Path('/var/tmp/rg-f1')
def check(ok,why):
    if not ok: raise RuntimeError(why)
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def bpf(k):
    return json.loads(sp.check_output(['/usr/sbin/bpftool','-j',k,'show'],timeout=12))
def status():
    check(platform.node()=='runtimeguard-worker-a','host')
    links=bpf('link')
    active={v['prog_id'] for v in links if v.get('attach_type')=='lsm_mac'}
    progs=bpf('prog')
    expected={'lsm_exec','lsm_file_open','lsm_connect'}
    hooks={v['name']:dict(id=v['id'],tag=v['tag'],maps=v['map_ids']) for v in progs
           if v['id'] in active and v.get('name') in expected}
    selected={i for v in hooks.values() for i in v['maps']}
    maps={v['name']:v['id'] for v in bpf('map') if v['id'] in selected}
    f1=[v['id'] for v in progs if v.get('name') in {'trace_execve','trace_openat','trace_open','trace_connect',
            'total_execve','total_open','total_openat','total_connect'}]
    groups=sorted(p.name for p in Path('/sys/fs/cgroup').glob('rg-f1-*'))
    return dict(kernel=platform.release(),target_sha256=digest('/bin/true'),target_size=Path('/bin/true').stat().st_size,
                worker_boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                cpu=sorted(os.sched_getaffinity(0)),online=Path('/sys/devices/system/cpu/online').read_text().strip(),
                cpu_model=next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
                stats_sysctl=Path('/proc/sys/kernel/bpf_stats_enabled').read_text().strip(),
                hooks=hooks,active_maps=maps,f1_programs=f1,groups=groups,
                generator=digest(base/'bin/generator'),observer=digest(base/'bin/observer'))
def run():
    data=sys.stdin.buffer.read()
    job=json.loads(data)
    name=job['id']
    check(re.fullmatch('[a-z][0-9]{2}-[0-9a-f]{12}',name),'bad run')
    d=base/'data'/name
    d.mkdir(mode=0o700)
    check(shutil.disk_usage(base).free>500*2**20,'disk')
    code=sp.run(['timeout','-k','5','125',str(base/'bin/observer')],input=data,cwd=d,timeout=140).returncode
    (d/'exit.json').write_text(json.dumps(dict(rc=code,mono_ns=time.monotonic_ns())))
    return code
if __name__=='__main__':
    if sys.argv[1]=='state':print(json.dumps(status()))
    elif sys.argv[1]=='run':sys.exit(run())
    else:raise SystemExit(2)
