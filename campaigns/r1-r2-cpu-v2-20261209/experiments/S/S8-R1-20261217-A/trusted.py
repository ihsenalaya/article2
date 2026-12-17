"""Single trusted witness in the isolated, held SC02 leaf."""
import json,sys,os,socket,time
from pathlib import Path
uid,pid,expected=sys.argv[1:]
rel=Path('/proc',pid,'cgroup').read_text().strip()
assert rel.startswith('0::/kubepods') and ('pod'+uid.replace('-','_')+'.slice/') in rel
folder=Path('/sys/fs/cgroup'+rel[3:])
assert folder.stat().st_ino==int(expected)
with socket.socket() as sock:
    sock.settimeout(2)
    tid=os.getpid()
    (folder/'cgroup.procs').write_text(str(tid))
    begin=time.monotonic_ns()
    result=sock.connect_ex(('10.44.1.30',32181))
    end=time.monotonic_ns()
    print(json.dumps(dict(tid=tid,uid=uid,leaf=int(expected),start=begin,end=end,errno=result)))
