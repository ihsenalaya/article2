"""Linux amd64, H0-only build using the A4 Go overlay and the 4-argument lock ABI."""
from pathlib import Path
import sys,subprocess,hashlib,os,json,shutil
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here))
from profile import TAG,fnv
p=Path(sys.argv[1]).resolve()
a4=p/'H100-activation-20261218-A4'
sys.path.insert(0,str(a4))
import build
out=Path(sys.argv[2]).resolve()
out.mkdir(mode=0o700)
obj=out/'bpf'
env=dict(os.environ,DEST=str(obj))
subprocess.run(['bash',p/'H100-activation-20261218-A3/build_bpf.sh'],env=env,check=True)
target=obj/'agent_x86_bpfel.o'
assert build.sha(target)=='ae0223cca798f5af6591debda22375dedcc6c350622002fdb53e4b63276f6b73'
s=(obj/'agent.bpf.c').read_text()
i=s.index('SEC("lsm/file_open")')
code=(here/'trees.h').read_text().replace('TREE_SEED',hex(fnv(TAG))+'ULL')
s=s[:i]+code+'\n'+build.once(s[i:],'resolve_path_decision(&file_rules, cgroup_id, path, len, default_allow)','h0_file(file, cgroup_id, path, len, default_allow)')
(obj/'agent.bpf.c').write_text(s)
subprocess.run(['clang','-target','bpfel','-mcpu=v1','-I'+env['LIBBPF'],'-I.','-Iheaders','-D__TARGET_ARCH_x86','-O2','-g','-fdebug-prefix-map='+str(obj)+'=.','-c','agent.bpf.c','-o',target],cwd=obj,check=True)
subprocess.run(['llvm-strip','-g',target],check=True)
hashed=build.sha(target)
text=(a4/'build.py').read_text()
text=build.once(text,'if sha(obj)!=expected["embedded_bpf_sha256"]:',f'if sha(obj)!="{hashed}":')
text=text.replace('agent-retire4','agent-h0trees5')
text=build.once(text,'    if e.Type==4 {','''    if e.Decision==1 {
        name:=make([]byte,0,len(e.Path))
        for _,c:=range e.Path{if c==0{break};name=append(name,byte(c))}
        fmt.Printf("H0_DENY %d %d %d %d %q\\n",e.TimestampNs,e.CgroupId,e.Tgid,e.Type,name)
    }
    if e.Type==4 {''')
(out/'generated.py').write_text(text)
namespace={'__file__':str(a4/'build.py'),'__name__':'profile_build'}
exec(compile(text,str(out/'generated.py'),'exec'),namespace)
namespace['build'](out/'agent',target)
data=out/'agent/build.json'
meta=json.loads(data.read_bytes())
meta.update(generator=build.sha(here/'build5.py'),tree=build.sha(here/'trees.h'),generated=build.sha(out/'generated.py'),profile=build.sha(here/'profile.py'))
data.write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
print(meta['image'])
