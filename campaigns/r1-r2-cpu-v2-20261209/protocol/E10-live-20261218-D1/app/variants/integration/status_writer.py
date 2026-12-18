"""Write restricted post-withdrawal messages in the authenticated E10 transport."""
import os, re, shlex
import e10_workload as w
from e10_workload import insist,readwire,un64,sha
WRITER=r'''
import os,sys,stat,hashlib,re
name=sys.argv[1]
if not re.fullmatch(r"e10-[a-f0-9]{64}-status",name):raise ValueError("filename")
data=sys.stdin.buffer.read(4098)
if sys.argv[2]=="prepare":
 if data:raise ValueError("nonempty status file")
 fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
 os.fchmod(fd,0o444)
 os.close(fd)
else:
 if len(data)>4096 or not data or b"\n" in data:raise ValueError("extent")
 fd=os.open(name,os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"r+b",buffering=0) as f:
  s=os.fstat(fd)
  if not (stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==0 and s.st_mode&0o777==0o444 and 0<=s.st_size<=3*4097):raise ValueError("metadata")
  if hashlib.sha256(f.read()).hexdigest()!=sys.argv[2]:raise ValueError("concurrent update")
  if f.write(data+b"\n")!=len(data)+1:raise IOError("short append")
  os.fsync(fd)
'''
def send_status(cycle,name,raw):
    ch=cycle.channel
    insist(ch.variant=="revoke" and name==w.file_name(ch.ctx,ch.index),"wrong stream")
    if ch.index<7:return False
    file="e10-"+ch.ctx+"-status"
    insist(re.fullmatch(r"e10-[a-f0-9]{64}-status",file),"context")
    prefix="cd /run/rg-h0/launch;python3 -IB -c "+shlex.quote(WRITER)+" "+file+" "
    if ch.index==7:
        insist(not hasattr(cycle,"status_bytes") and ch.position==3,"reopening")
        cycle.a.sh(prefix+"prepare",timeout=4)
        cycle.status_bytes=b""
        return False
    status_record(raw,ch.ctx,ch.index)
    insist(ch.fenced and ch.sealed and cycle.status_bytes.count(b"\n")==ch.index-9,"status order")
    cycle.a.sh(prefix+cycle.a.sha(cycle.status_bytes),raw,timeout=4)
    cycle.status_bytes+=raw+b"\n"
    return True

from status_reader import status_record
