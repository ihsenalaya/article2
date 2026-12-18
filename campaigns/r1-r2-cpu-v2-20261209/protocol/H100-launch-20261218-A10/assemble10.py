"""Generate the A10 control path from frozen H0 sources. No allocation."""
import ast,sys,inspect,hashlib
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
A9=HERE.parent/'H100-launch-20261218-A9'
sys.path[:0]=[str(HERE),str(A9)]
import binding10 as b
import prospective as life
import assemble9 as a
from assemble import once
from guard6 import need
PROFILE='H0-A10-result-witness'
original=a.original
PINS=a.PINS
MARK=a.MARK

def load_guard(folder):
    g=ModuleType("guard10")
    exec(compile((folder/'guard6.py').read_bytes(),'<generated guard>','exec'),g.__dict__)
    need(g.PROFILE==PROFILE and g.RUNTIME==original.RUNTIME and g.IMAGE==original.IMAGE
         and g.BLOCKED_EXE==original.BLOCKED_EXE,"changed runtime or executable guard")
    return g

def verifier():
    code=(HERE.parent/'H100-activation-20261218-A3/assignment_control.py').read_text()
    verify=code[code.index('def attestation('):code.index(' body=dict(Session=session')]
    verify=once(verify,'def attestation(w,m,alloc,pin,trace):','def result_attestation(w,m,alloc,ctx):')
    verify=verify[:verify.index(' ctx=dict(ID=')]+verify[verify.index(' nonce=sha(wire('):]
    return once(verify,"  gpu=device(w,nonce,m['GPU'])","""  n=STATE/'nvat/local'
  authenticated_nras(n/'usr/bin/nvattest',n/'usr/lib/x86_64-linux-gnu',w/'record',w/'raw-hash',w/'nras')
  project.project(w/'nras',d/'identity/local',w/'record',w/'raw-hash')
  gpu=local(w/'nras/fixture.json')
  require(gpu['UEID']==m['UEID'],'device attestation mismatch')""")

def change(code):
    code=once(code,"import retirement, fence","import retirement, fence, binding10, assignment_control")
    # Same live checks and absolute deadlines as the loading loop. Refresh the
    # permit only while still valid, before beginning the causal checkpoint.
    checks=code[code.index('  x=snapshot(w,record,pins,"running",report'):code.index('  if tick%6==0:')]
    checks=once(checks,"now-last['Body']['Issued']>=4","now-last['Body']['Issued']>=1")
    code=once(code,"   observe_state('checkpoint-start')",
        ''.join(' '+x+'\n' for x in checks.splitlines())+
        "   observe_state('checkpoint-start')\n   binding10.take(assignment_control,w)")
    code=once(code," verify_tail(w,tip)\n if engine", """ verify_tail(w,tip)
 binding10.finish(assignment_control,w,result_attestation)
 note('result-attested',engine=engine)
 if engine""")
    return once(code,'def verify_tail(w,tip):',verifier()+'\ndef verify_tail(w,tip):')

def build(out):
    life.build(out)
    (out/'binding10.py').write_bytes((HERE/'binding10.py').read_bytes())
    for f in sorted(out.iterdir()):
        if not f.is_file() or f.suffix not in ('.py','.txt','.sh'):continue
        text=f.read_text().replace('/act9','/act10').replace('rg-a9-','rg-a10-')
        text=text.replace('handler9.py','handler10.py').replace('entry_state9.py','entry_state10.py')
        if f.name=='guard6.py':text=once(text,life.LABEL,PROFILE)
        if f.name=='admit6.py':text=change(text)
        if f.name=='linux_sequence.py':
            text=once(text,'            retirement.verify_files(w,',"""            need(a.local(w/'corroborated')['cuda_nvml_assignment'] is True,'missing result witness')
            retirement.verify_files(w,""")
        if f.name in ('handler9.py','entry_state9.py'):
            f=f.rename(f.with_name(f.name.replace('9.py','10.py')))
        if f.suffix=='.py':ast.parse(text)
        f.write_bytes(text.encode())
    base=out/'verified'
    pre=base/'H100-R5-20261217/preflight.py'
    s=once(pre.read_text(),life.LABEL,PROFILE)
    s=once(s,'def wait_for_retirement(',inspect.getsource(b.cuda_identity)+'\n'+inspect.getsource(b.register_result)+'\ndef wait_for_retirement(')
    s=once(s,'wait_for_retirement(h0._sentinel(action.split("-")[1],path))',
           'wait_for_retirement(register_result(h0._sentinel(action.split("-")[1],path),expected))')
    s=once(s,'def wait_for_retirement(result,limit=20):','def wait_for_retirement(result,limit=30):')
    ast.parse(s)
    pre.write_bytes(s.encode())
    hashes={p.name:original.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=original.digest(original.manifest_bytes(hashes))
    original.verify_stack(base,pin)
    need(pin!=(out/'stack-pin').read_text() and len(hashes)==8,'missing new stack')
    (out/'stack-pin').write_bytes(pin.encode())
    g=load_guard(out)
    need(g.env(pin)==dict(PINS,RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pin),'inconsistent profile')
    need('rg-a10-restore' in (out/'session.sh').read_text() and
         'rg-a10-restore' in (out/'manage.py').read_text(),'restoration mismatch')
    return {f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
            for f in out.rglob('*') if f.is_file()}

if __name__=="__main__":
    print(len(build(Path(sys.argv[1]))),"public A10 inputs built")
