"""CPU-only demonstration. The access control in this fixture is a Python audit hook."""
import ast,atexit,sys,os,time,json,hashlib,signal,itertools,logging
from pathlib import Path
from typing import Any,Callable
mode=sys.argv[1]
src=Path('/work/utils.py').read_bytes()
assert hashlib.sha256(src).hexdigest()=='e550c68c924e1c0babaf31fc629e900c1d3b6ecbcf10aa88442d39b405b7102a'
assert hashlib.sha256(Path('/work/tabulate/__init__.py').read_bytes()).hexdigest()=='cd7815765fc75be9a9ea7638b7ad3b259db64cc7a02a6297f3ccf0186ec9b9a2'
sys.path.insert(0,'/work')
def subset(raw,path,names):
    fns=[f for f in ast.parse(raw).body if isinstance(f,ast.FunctionDef) and f.name in names and (f.name!='compile_times' or len(f.body)>1)]
    assert set(f.name for f in fns)==set(names)
    exec(compile(ast.Module(fns,type_ignores=[]),path,'exec'),globals())

subset(Path('/work/candidate.py').read_bytes(),'candidate',['first_callback'])
subset(Path('/work/life.py').read_bytes(),'life',['wait_for_retirement'])
log=logging.getLogger('fixture')
compilation_time_metrics={'demo':[.1]}
active=True
def observed(event,args):
    if event=='open' and type(args[0]) is str and (args[0].startswith('/work/tabulate/') or args[0] in ('/tmp/trial','/work/utils.py')):
        print('OPEN',args[0].split('/')[-1],int(active),flush=True)
        if not active:raise PermissionError('synthetic denial')
sys.addaudithook(observed)
if mode!='original':stage=first_callback()

# One actual callback from the pinned PyTorch source and a separate temporary file example.
subset(src,'/work/utils.py',['tabulate','compile_times','dump_compile_times'])
@atexit.register
def temporary():
    with open('/tmp/trial','wb') as f:f.write(b'test')
    if mode=='fault':raise ValueError('synthetic callback failure')

result=dict(engine='simulation',labels=['A'])
if mode=='original':
    wait_for_retirement(result,limit=5)
    active=False
else:
    # Observe the synthetic revocation when the parent grants normal retirement.
    native=wait_for_retirement
    def wait_for_retirement(*args,**kw):
        global active
        native(*args,**kw)
        active=False
    print(json.dumps(stage(result)),flush=True)
