"""Controlled changes in a temporary additional runtime on the enrolled workers."""
import os,sys,hashlib,time,subprocess as sp,shutil,socket,re,stat,json
from pathlib import Path
root=Path('/opt/rg-s')
config=Path('/etc/containerd/config.toml')
saved=root/'initial.toml'
staged=root/'staged.toml'
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def swap(src):
    tmp=config.with_name('config.rg-s.new')
    assert not tmp.exists() and not tmp.is_symlink()
    shutil.copy2(src,tmp)
    os.replace(tmp,config)
def restart():
    sp.run(['systemctl','restart','containerd'],check=True,timeout=60)
    for i in range(25):
        if sp.run(['ctr','version'],capture_output=True,timeout=5).returncode==0:return
        time.sleep(1)
    raise RuntimeError('containerd not responding')
def generate(text):
    if 'rgstartup' in text or 'rg-s' in text: raise ValueError('already configured')
    pattern=r'''(?m)^([ \t]*)\[(plugins\.(?:'io.containerd.cri.v1.runtime'|"io.containerd.cri.v1.runtime"|'io.containerd.grpc.v1.cri'|"io.containerd.grpc.v1.cri")\.containerd\.runtimes\.runc)\][ \t]*$'''
    m=re.search(pattern,text)
    if not m:raise ValueError('unexpected containerd runtime stanza')
    key=m[2][:-4]+'rgstartup'
    return text.rstrip()+'\n\n'+f'''[{key}]
  runtime_type = "io.containerd.runc.v2"
  [{key}.options]
    BinaryName = "/opt/rg-s/runtime"
    SystemdCgroup = true
'''
def main(op):
    assert socket.gethostname() in ('runtimeguard-worker-a','runtimeguard-worker-b') and os.geteuid()==0
    assert not config.is_symlink() and config.stat().st_uid==0
    if op=='install':
        assert not saved.exists() and not staged.exists()
        assert Path('/usr/sbin/runc').is_file() and (root/'runtime').stat().st_uid==0
        text=config.read_text()
        assert re.search(r'SystemdCgroup\s*=\s*true',text)
        new=generate(text)
        shutil.copy2(config,saved)
        staged.write_text(new)
        shutil.copymode(config,staged)
        out=sp.check_output(['containerd','--config',str(staged),'config','dump'])
        assert b'/opt/rg-s/runtime' in out and b'rgstartup' in out
        assert digest(saved)==digest(config)
        swap(staged)
        try:restart()
        except BaseException:
            swap(saved);restart();raise
    elif op=='restore':
        if saved.exists() and digest(saved)!=digest(config):
            assert digest(config)==digest(staged)
            swap(saved);restart()
        if saved.exists():assert digest(config)==digest(saved)
    else:raise ValueError(op)
    print(json.dumps(dict(op=op,config=digest(config),initial=digest(saved) if saved.exists() else None,utc=time.time_ns())))
if __name__=='__main__':main(sys.argv[1])
