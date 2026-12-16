"""Read only RuntimeGuard maps linked to the active LSM programs."""
import json,subprocess as sp,sys,time,socket
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

def read(*args):
    return json.loads(sp.check_output(['/usr/sbin/bpftool','-j',*args]))

def snapshot(ids):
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
        data['configs']={i:future.result() for i,future in configs.items()}
    if not ids:
        data['all_configs']=read('map','dump','id',str(maps['cgroup_configs']))
    return dict(start=t,end=time.monotonic_ns(),maps=maps,data=data,
                hooks={p['name']:p['id'] for p in progs},boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())

if __name__=='__main__':
    if sys.argv[1]=='control':
        t=time.monotonic_ns()
        with socket.create_connection(('10.44.1.30',int(sys.argv[2])),timeout=2) as c:
            msg=(sys.argv[3]+'\n').encode()
            c.sendall(msg)
            assert c.makefile('rb').readline()==msg
        print(json.dumps(dict(start=t,end=time.monotonic_ns(),marker=sys.argv[3])))
    else:
        print(json.dumps(snapshot(sys.argv[2:])))
