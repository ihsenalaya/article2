"""Read the pinned layers, keeping only the Linux dependency subset for local probes."""
import sys,os,tarfile,gzip,hashlib,time,re,json,concurrent.futures,shutil
from pathlib import Path,PurePosixPath
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import image_scan as im
base=Path(sys.argv[2])
m=im.metadata("manifests",im.MANIFEST)
assert m['config']['digest']==im.CONFIG
def keep(p):
 if p.startswith(('usr/lib/python3.12/','etc/inputrc','etc/ld.so','etc/alternatives/','usr/share/terminfo/')):
  return True
 if p in ['usr/bin/python3.12','usr/bin/python3','usr/bin/ip','usr/sbin/ip','usr/bin/which','usr/bin/env','usr/bin/cat','usr/bin/true','usr/bin/ldd','usr/lib64/ld-linux-x86-64.so.2','lib64','lib','sbin','bin','usr/local/cuda','usr/local/cuda/bin/nvcc','usr/local/cuda-13.0/bin/nvcc','usr/local/cuda-13/bin/nvcc']:
  return True
 if p.startswith(('usr/lib/x86_64-linux-gnu/','lib/x86_64-linux-gnu/')) and '.so' in p and p.count('/')<=4:
  return True
 if p.startswith(('usr/local/lib/python3.12/dist-packages/','usr/lib/python3/dist-packages/')) and p.endswith(('.py','.pth')):
  return True
 return False
def scan(i):
 layer=m['layers'][i]
 done=base/(str(i)+'.json')
 area=base/str(i)
 if done.exists() and json.loads(done.read_bytes())['sha']==layer['digest']:return
 for a in range(3):
  try:
   files={};ls={};white=[];count=0;total=0
   with im.remote("blobs",layer['digest']) as fp:
    stream=im.Measured(fp)
    with gzip.GzipFile(fileobj=stream,mode='rb') as gz,tarfile.open(fileobj=gz,mode='r|',bufsize=2**18) as tar:
     for o in tar:
      count+=1;tar.members.clear()
      name=o.name.removeprefix('./')
      if '/.wh.' in name or name.startswith('.wh.'):white.append(name)
      if not keep(name):continue
      assert not name.startswith('/') and '..' not in PurePosixPath(name).parts
      if o.issym() or o.islnk():
       ls[name]=[o.issym(),o.linkname];continue
      if not o.isfile() or o.size>32*1024**2:continue
      z=tar.extractfile(o).read();total+=len(z)
      if total>780*1024**2:raise ValueError('size cap')
      dst=area/name
      dst.parent.mkdir(exist_ok=True,parents=True)
      dst.write_bytes(z)
      files[name]=[hashlib.sha256(z).hexdigest(),o.mode&0o755]
    while stream.read(1024*1024):pass
   assert stream.n==layer['size'] and 'sha256:'+stream.h.hexdigest()==layer['digest']
   done.write_text(json.dumps(dict(sha=layer['digest'],files=files,links=ls,whiteouts=white,count=count,bytes=total),sort_keys=True))
   print('verified',i,stream.n,len(files),total,flush=True)
   return
  except Exception as x:
   print('retry',i,type(x).__name__,getattr(x,'code',None),flush=True);time.sleep(a*3+1)
 raise ValueError('failed layer '+str(i))
base.mkdir(exist_ok=True)
ids=list(map(int,sys.argv[3:])) or [0,7,26,34,8,19,20]+[i for i in range(len(m['layers'])) if i not in (0,7,8,19,20,26,34)]
with concurrent.futures.ThreadPoolExecutor(3) as pool:list(pool.map(scan,ids))
