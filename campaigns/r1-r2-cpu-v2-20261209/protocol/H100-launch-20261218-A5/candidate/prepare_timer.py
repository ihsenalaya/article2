"""A6 candidate. Use a separate CPU builder with the exact A5 OCI image, no network,
no GPU and no credentials. Generates local derived files, never edits an installation.
No data from this preparation qualify H0.
"""
import ast, hashlib, importlib.metadata, json, os, re, shutil, sys
from pathlib import Path
SOURCE='8e900286e9175579e34f0a63c62ec2cedf420e5de6953f411964cc4424cf2fd2'
KERNEL='8d0d1e174369622613b0e4819eca8605ba49ece6136b45e39200658e264b15cc'
IMAGE='sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484'
def check(ok,why):
    if not ok: raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def recipe(raw):
    check(digest(raw)==SOURCE,'unrecognized installed FlashInfer source')
    tree=ast.parse(raw)
    fun,=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='get_globaltimer_kernel']
    call,=[n for n in ast.walk(fun) if isinstance(n,ast.Call) and getattr(n.func,'id','')=='load_inline']
    kernel=ast.literal_eval(fun.body[1].value)
    check(digest(kernel.encode())==KERNEL,'timer implementation changed')
    args={k.arg:ast.literal_eval(k.value) for k in call.keywords if k.arg!='cuda_sources'}
    check(args['name']=='flashinfer_globaltimer' and args['functions']==['get_globaltimer_timestamp'],'binding drift')
    return fun,dict(args,cuda_sources=kernel)
def loader(expected):
    check(re.fullmatch('[a-f0-9]{64}',expected),'invalid artifact digest')
    return f'''def get_globaltimer_kernel():
    from pathlib import Path
    from importlib.util import spec_from_file_location,module_from_spec
    import hashlib,os,stat
    artifact=Path("/opt/rg-timer/flashinfer_globaltimer.so")
    st=artifact.lstat()
    if (artifact.resolve()!=artifact or not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or
            st.st_mode & 0o022 or not os.statvfs(artifact).f_flag & os.ST_RDONLY or
            hashlib.sha256(artifact.read_bytes()).hexdigest()!="{expected}"):
        raise RuntimeError("unverified timer")
    spec=spec_from_file_location("flashinfer_globaltimer",artifact)
    mod=module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.get_globaltimer_timestamp
'''
def render(raw,expected):
    fun,params=recipe(raw)
    parts=raw.decode().splitlines(keepends=True)
    adapted=''.join(parts[:fun.lineno-1])+loader(expected)+''.join(parts[fun.end_lineno:])
    compile(adapted,'utils.py','exec')
    return adapted.encode()
def build(folder):
    check(sys.version_info[:2]==(3,12) and not list(Path('/dev').glob('nvidia*')),'CPU builder required')
    check(not folder.exists(),'fresh destination required')
    check(importlib.metadata.version('flashinfer-python')=='0.7.3','FlashInfer release')
    raw=Path('/usr/local/lib/python3.12/dist-packages/flashinfer/utils.py').read_bytes()
    _,kwargs=recipe(raw)
    os.environ.update(CUDA_VISIBLE_DEVICES='',CUDA_HOME='/usr/local/cuda',TORCH_CUDA_ARCH_LIST='9.0',MAX_JOBS='2')
    import torch
    check(torch.__version__.split('+')[0]=='2.14.0' and torch.version.cuda=='13.0','framework mismatch')
    from torch.utils.cpp_extension import load_inline
    folder.mkdir()
    scratch=folder/'scratch'
    scratch.mkdir(mode=0o700)
    lib=load_inline(build_directory=str(scratch.resolve()),**kwargs)
    check(callable(lib.get_globaltimer_timestamp),'timer missing')
    so=Path(lib.__file__).resolve()
    check(so.is_relative_to(scratch.resolve()) and so.name=='flashinfer_globaltimer.so','foreign module')
    out=folder/'flashinfer_globaltimer.so'
    shutil.copyfile(so,out)
    dh=digest(out.read_bytes())
    changed=render(raw,dh)
    (folder/'utils.py').write_bytes(changed)
    manifest=dict(sha256=dh,overlay=digest(changed),upstream=SOURCE,kernel=KERNEL,
                  expected_image=IMAGE,arch='sm_90',cuda=torch.version.cuda,torch=torch.__version__)
    (folder/'manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':build(Path(sys.argv[1]))
