"""A per-slot tracefs instance, independent of RuntimeGuard. Worker A only."""
import sys,os,time,json,re,socket
from pathlib import Path
assert os.geteuid()==0 and socket.gethostname()=='runtimeguard-worker-a'
name=sys.argv[1]
assert re.fullmatch('rgs-[a-z0-9-]+',name)
top=Path('/sys/kernel/tracing/instances')/name
boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def setval(path,v):
    (top/path).write_text(str(v)+'\n')
def trace(target,where=None):
    if where:setval('events/'+target+'/filter',where)
    setval('events/'+target+'/enable',1)
if sys.argv[2]=='open':
    top.mkdir()
    setval('tracing_on',0)
    setval('trace_clock','mono')
    setval('buffer_size_kb',int(sys.argv[3]) if len(sys.argv)>3 else 1024)
    if len(sys.argv)>3:setval('options/record-tgid',1)
    for x in ('cgroup_mkdir','cgroup_rmdir'):trace('cgroup/'+x)
    trace('sched/sched_process_exec','filename == "/probe" || filename == "/runtime-guard-launcher"')
    trace('sched/sched_process_exit','comm == "probe" || comm == "runtime-guard-l"')
    trace('syscalls/sys_enter_connect')
    trace('syscalls/sys_exit_connect')
    setval('tracing_on',1)
    print(json.dumps(dict(start=time.monotonic_ns(),boot=boot,clock=(top/'trace_clock').read_text().strip())))
elif sys.argv[2]=='close':
    setval('tracing_on',0)
    try:
        stats=[(p/'stats').read_text() for p in (top/'per_cpu').glob('cpu[0-9]*')]
        lines=[l for l in (top/'trace').read_text().splitlines() if not l.startswith('#')]
        if (top/'options/record-tgid').read_text().strip()=='1':
            # Shared series trace: the task name cache is unreliable with many tasks, so probe processes are identified by
            # their exec event and connect lines are kept by thread group, whatever name the kernel cached.
            probes=set(re.findall(r'sched_process_exec: filename=/probe pid=(\d+)',chr(10).join(lines)))
            def keep(l):
                if 'sys_connect' not in l:return True
                m=re.match(r'^\s*.+?-\d+\s+\(\s*(\d+|-+)\)\s',l)
                return (m is not None and m[1] in probes) or (m is not None and m[1].startswith('-') and ('probe-' in l or '<...>-' in l))
            rows=[l for l in lines if keep(l)]
        else:
            rows=[l for l in lines if 'sys_connect' not in l or 'probe-' in l]
        print(json.dumps(dict(end=time.monotonic_ns(),stats=stats,boot=boot,trace=rows)))
    finally:
        setval('events/enable',0)
        top.rmdir()
