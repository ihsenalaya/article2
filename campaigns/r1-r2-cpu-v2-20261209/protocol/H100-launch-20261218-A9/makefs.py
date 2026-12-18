import os,sys,stat,json,re,hashlib
from pathlib import Path
src=Path('layers')
dst=Path(sys.argv[1])
assert not dst.exists()
dst.mkdir(mode=0o700)
plan={}
for i in range(40):
 q=json.loads((src/f"{i}.json").read_bytes())
 for w in q["whiteouts"]:
  path=Path(w)
  if path.name=='.wh..wh..opq':
   base=str(path.parent)
  else:
   if not path.name.startswith(".wh."):raise ValueError(w)
   base=str(path.parent/path.name[4:])
  for v in list(plan):
   if v==base or v.startswith(base+'/'):del plan[v]
 for k,v in q['files'].items():plan[k]=(i,v)
 for k,v in q['links'].items():plan[k]=(i,v)
def check(path):
 return not path.startswith('/') and '..' not in Path(path).parts and path!= '.'
def ok(p):
 return ('dist-packages/' not in p and '__pycache__/' not in p and
    ('/x86_64-linux-gnu/' not in p or re.search('/(lib(?:c[.-]|m[.-]|db|uuid|readline|libc|dl|util|z|bz|ssl|crypto|ffi|ncurses|pthread|resolv|tinfo|expat|gmp|lzma|bpf|bsd|mnl|xtables|elf|cap|gcc|edit|stdc|selinux|pcre|md|crypt|attr|nss|pcre|tinfo|nl-|tinfo|pam|systemd|gcrypt|gpg-error|zstd|nvidia-ml|rt[.-]|uuid)|ld-linux)',p)))
files={}
for name,(idx,(value,mode)) in plan.items():
 assert check(name)
 if not ok(name) or isinstance(value,bool):continue
 raw=src/str(idx)/name
 assert hashlib.sha256(raw.read_bytes()).hexdigest()==value
 target=dst/name
 target.parent.mkdir(parents=True,exist_ok=True)
 os.link(raw,target)
 os.chmod(raw,mode&0o755)
 files[name]=value
for name,(idx,(flag,link)) in sorted(plan.items(),key=lambda x:-len(x[0].split('/'))):
 if not ok(name) or not isinstance(flag,bool):continue
 target=dst/name
 assert not target.exists() and not target.is_symlink() and target.resolve().is_relative_to(dst.resolve())
 target.parent.mkdir(parents=True,exist_ok=True)
 if flag:
  os.symlink(link,target)
 elif check(link) and link in files:
  os.link(dst/link,target)
 else: raise ValueError(name)
 files[name]=link
for d in ['dev','tmp','proc','work','run','home']:
 (dst/d).mkdir(exist_ok=True)
(dst/'dev/null').touch()
(dst/'dev/urandom').touch()
(dst/'dev/random').touch()
(dst/'work/check.py').touch()
print('files',len(files),'digest',hashlib.sha256(json.dumps(files,sort_keys=True).encode()).hexdigest())
print([s for s in files if s in ['bin','sbin','lib','lib64','usr/bin/ip','usr/bin/python3.12','etc/inputrc','usr/local/cuda'] or 'lib-dynload/_uuid' in s])
print('candidates')
n=0
for k,(idx,(v,mode)) in plan.items():
 if k.endswith('.py') and type(v)==str and 'dist-packages' in k and '/tests/' not in k:
  raw=(src/str(idx)/k).read_bytes()
  if not any(z in raw for z in [b"getnode(",b"uuid1(",b'"ip"',b"'ip'",b'bin/ip',b'import readline',b'ip link', b'ip route',b'_ip_getnode']):continue
  for i,s in enumerate(raw.decode(errors="replace").splitlines(),1):
   if re.search(r"""\b(?:uuid1|getnode)\(|\bimport readline|['\"]ip['\"], *["'](?:addr|link|route|-\w)|/sbin/ip\b|['\"]ip (?:addr|link|route)""",s):
    if n<120:print(k.split('dist-packages/')[-1],i,s.strip()[:87])
    n+=1
print('hits',n)
