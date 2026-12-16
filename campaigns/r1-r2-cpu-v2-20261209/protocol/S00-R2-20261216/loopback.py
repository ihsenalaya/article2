"""Offline plumbing only. Run through unshare -Urn, no network interface except lo."""
import collections,json,os,secrets,subprocess as sp,sys,time
from pathlib import Path
import socket
assert [n for i,n in socket.if_nameindex()]==['lo']
sp.run(['ip','link','set','lo','up'],check=True)
sp.run(['ip','addr','add','10.44.1.30/32','dev','lo'],check=True)
trial=secrets.token_hex(16)
env=dict(os.environ,RG_S_TRIAL=trial,RG_S_PILOT='10.44.1.30',GODEBUG='asyncpreemptoff=1')
probe=Path(sys.argv[1]).resolve()
witness=Path(__file__).resolve().parent.parent/'S00-R1-20261216/tools/receiver.py'
dest=Path(sys.argv[2])
dest.mkdir()
with (dest/'witness.jsonl').open('xb') as f:
    srv=sp.Popen([sys.executable,'-Bu',witness],env=env,stdout=f)
    try:
        for i in range(500):
            if (dest/'witness.jsonl').stat().st_size:break
            assert srv.poll() is None
            time.sleep(.01)
        assert (dest/'witness.jsonl').stat().st_size
        with (dest/'probe.jsonl').open('xb') as p:sp.run([probe],stdout=p,env=env,timeout=25,check=True)
        for i in range(200):
            if len((dest/'witness.jsonl').read_bytes().splitlines())>=1001:break
            time.sleep(.01)
    finally:
        srv.terminate()
        srv.wait(5)
def read(k):return list(map(json.loads,(dest/k).read_bytes().splitlines()))
a=read('probe.jsonl');r=read('witness.jsonl')
assert len(a)==len(r)-1==1000 and r[0]['trial']==trial
assert all(not x['duplicate'] for x in r[1:]) and all(x['connect_errno']==0 for x in a)
assert {x['id'] for x in a}=={x['id'] for x in r[1:]}=={f'{trial}/{i:04d}/{port}' for i in range(500) for port in [32181,32182]}
assert collections.Counter(x['due_ns'] for x in a)==collections.Counter({min(x['due_ns'] for x in a)+i*20_000_000:2 for i in range(500)})
print('Isolated loopback, no RuntimeGuard. 500 pairs, 1000 unique receipts, zero socket errors. Peak scheduling lag (ns)',max(x['begin_ns']-x['due_ns'] for x in a))
