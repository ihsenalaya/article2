"""Worker maintenance between variants. Never move a listening socket."""
import os,socket,stat,time,json
from pathlib import Path
assert os.geteuid()==0 and socket.gethostname() in ('runtimeguard-worker-a','runtimeguard-worker-b')
p=Path('/run/rg-s/agent.sock')
if not p.exists():
    print(json.dumps(dict(result='absent')))
else:
    old=p.lstat()
    assert stat.S_ISSOCK(old.st_mode) and old.st_uid==0
    assert not any(line.rstrip().endswith(' '+str(p)) for line in Path('/proc/net/unix').read_text().splitlines())
    assert p.lstat().st_ino==old.st_ino
    p.unlink()
    print(json.dumps(dict(result='unbound',inode=old.st_ino,mono=time.monotonic_ns())))
