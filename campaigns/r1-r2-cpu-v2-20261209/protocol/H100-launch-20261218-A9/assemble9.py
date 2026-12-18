"""Generate H0 A9 from the immutable A8 sources. No allocation or deployment."""
import ast,hashlib,sys
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
A8=HERE.parent/'H100-launch-20261218-A8'
sys.path.insert(0,str(A8))
import assemble8
from assemble import once
import guard6 as original
from guard6 import need
PROFILE='H0-A9-sync-single-gpu'
PINS={'VLLM_USE_DEEP_GEMM':'0','INPUTRC':'/dev/null','VLLM_ENABLE_V1_MULTIPROCESSING':'0'}
MARK='H0 vLLM client verified InprocClient'

def load_guard(folder):
    g=ModuleType("guard9")
    code=(folder/'guard6.py').read_bytes()
    exec(compile(code,'<generated guard>','exec'),g.__dict__)
    need(g.PROFILE==PROFILE and g.RUNTIME==original.RUNTIME and g.IMAGE==original.IMAGE
         and g.BLOCKED_EXE==original.BLOCKED_EXE,"changed runtime or executable guard")
    return g

def build(out):
    assemble8.build(out)
    for f in sorted(out.iterdir()):
        if not f.is_file() or f.suffix not in ('.py','.txt','.sh'):continue
        text=f.read_text().replace('/act8','/act9').replace('rg-a8-','rg-a9-')
        text=text.replace('handler8.py','handler9.py').replace('entry_state8.py','entry_state9.py')
        if f.name=='guard6.py':
            text=once(text,original.PROFILE,PROFILE)
            text=once(text,'return dict(RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pinned)',
                 'return dict(RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pinned,**'+repr(PINS)+')')
            text=once(text,'markers={"backend":','markers={"client":'+repr(MARK)+',"backend":')
        if f.name in ('handler8.py','entry_state8.py'):
            f=f.rename(f.with_name(f.name.replace('8.py','9.py')))
        if f.suffix=='.py':ast.parse(text)
        f.write_bytes(text.encode())
    base=out/'verified'
    pre=base/'H100-R5-20261217/preflight.py'
    s=once(pre.read_text(),original.PROFILE,PROFILE)
    s=once(s,'    require(os.environ["RG_H0_PROFILE"]',
        '    require(all(os.environ.get(k)==v for k,v in '+repr(PINS)+'.items()),"engine environment drift")\n'
        '    require(os.environ["RG_H0_PROFILE"]')
    ast.parse(s)
    pre.write_bytes(s.encode())
    model=base/'H100-R3-20261217/h0.py'
    s=once(model.read_text(),'    setup_environment()',
        '    check(all(os.environ.get(k)==v for k,v in '+repr(PINS)+'.items()),"unapproved H0 engine environment")\n'
        '    setup_environment()')
    s=once(s,'        params=SamplingParams(',
        '        check(type(llm.llm_engine.engine_core).__name__=="InprocClient","wrong engine client")\n'
        '        print('+repr(MARK)+',flush=True)\n'
        '        params=SamplingParams(')
    ast.parse(s)
    model.write_bytes(s.encode())
    hashes={p.name:original.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=original.digest(original.manifest_bytes(hashes))
    original.verify_stack(base,pin)
    need(pin!=(out/'stack-pin').read_text() and len(hashes)==8,'missing new stack')
    (out/'stack-pin').write_bytes(pin.encode())
    guard=load_guard(out)
    need(guard.env(pin)==dict(PINS,RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pin),'inconsistent profile')
    for f in out.rglob('*'):
        if f.is_file() and f.suffix in ('.py','.sh','.txt'):
            need(not any(k in f.read_text() for k in ('/act8','handler8.py','entry_state8.py','rg-a8-',original.PROFILE)),'stale input')
    need('rg-a9-restore' in (out/'session.sh').read_text() and
         'rg-a9-restore' in (out/'manage.py').read_text(),'restoration mismatch')
    return {f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
            for f in out.rglob('*') if f.is_file()}

if __name__=="__main__":
    print(len(build(Path(sys.argv[1]))),"public A9 inputs built")
