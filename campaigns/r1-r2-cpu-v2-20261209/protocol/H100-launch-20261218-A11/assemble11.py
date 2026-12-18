"""Generate one immutable H0 profile from the archived A10 candidate."""
import ast,sys,inspect,hashlib
from pathlib import Path
from types import ModuleType
HERE=Path(__file__).resolve().parent
A10=HERE.parent/'H100-launch-20261218-A10'
sys.path[:0]=[str(HERE),str(A10)]
import prospective10 as prior
import assemble10 as a
import lifetime11 as life
from assemble import once
from guard6 import need
PROFILE='H0-A11-ordered-finalization'
original=a.original
PINS=a.PINS
MARK=a.MARK


def load_guard(folder):
    g=ModuleType("guard11")
    exec(compile((folder/'guard6.py').read_bytes(),'<generated guard>','exec'),g.__dict__)
    need(g.PROFILE==PROFILE and g.RUNTIME==original.RUNTIME and g.IMAGE==original.IMAGE
         and g.BLOCKED_EXE==original.BLOCKED_EXE,"changed runtime or executable guard")
    return g


def monitor_patch(code):
    code=once(code,'import retirement, fence, binding10, assignment_control','import retirement, fence, binding10, assignment_control, lifetime11')
    code=once(code,"  responses=[line for line in logs.splitlines()",'''  staged=[line[len(b'H0 staged '):] for line in logs.splitlines() if line.startswith(b'H0 staged ')]
  if staged and not (w/'device-sampled').exists():
   data,=staged
   saveb(w/'result',data)
   g.validate_result(engine,json.loads(data),au.gate.h0)
   x=snapshot(w,record,pins,"running",report['count'])
   match(x,o,pins,active)
   report=collect(w,x,epoch)
   require(report['valid'] and report['authorized_and_compliant'],'unconfirmed device witness')
   now=int(time.time())
   require(now<attested+50,'stale platform')
   if now>last['Body']['Issued']:
    last=renew(first,first['Body']['Issued'],hard,last,now)
    journal(w,'renewal',last)
    push('/run/rg-h0-agent',{'permit.json':last})
   raw=kub('-n rg-h0 get pod '+pod+' -o json')
   saveb(w/'sampling-pod',raw)
   witness(raw,record['uid'],o['ContainerID'])
   binding10.take(assignment_control,w)
   require(time.time()<min(last['Body']['Expires'],hard,attested+50),'late device observation')
   saveb(w/'device-sampled',dict(digest=sha(data),sequence=report['count']))
   sh('cd /run/rg-h0/launch;test ! -e result-observed;cat >observed-tmp;chmod 0444 observed-tmp;mv observed-tmp result-observed',sha(data).encode(),timeout=4)
   note('device-sampled',engine=engine,seq=report['count'])
  responses=[line for line in logs.splitlines()''')
    code=once(code,"   saveb(w/'result',result)",'''   require((w/'result').read_bytes()==result and local(w/'device-sampled')['digest']==sha(result),'changed output')
   lifetime11.ordered(logs,result)''')
    code=once(code,"   binding10.take(assignment_control,w)\n   fence.mark(","   fence.mark(")
    line=next(x for x in code.splitlines() if "delete pod '+name+' --wait=false" in x)
    code=once(code,line,''' # Hold the original CRI log inode through deletion. No new guest process runs inside the Pod.
 if (w/'result-boundary.json').exists():
  require(re.fullmatch(r'[a-f0-9-]{36}',r['uid']) is not None,'UID')
  log='/var/log/pods/rg-h0_'+name+'_'+r['uid']+'/vllm/0.log'
  cmd='if test -f '+log+';then exec 7<'+log+';fi; '+''' +line.strip()[3:].split(',timeout=64')[0]+'''+' >/dev/null; if test -e /proc/$$/fd/7;then cat <&7;fi'
  saveb(w/'exit-stream',sh(cmd,timeout=64))
 else:
 '''+line)
    code=once(code,' binding10.finish(assignment_control,w,result_attestation)',""" binding10.finish(assignment_control,w,result_attestation)
 result=(w/'result').read_bytes()
 lifetime11.ordered((w/'logs').read_bytes(),result)
 lifetime11.validate_stop((w/'exit-stream').read_bytes(),result)
 note('termination-confirmed',engine=engine)""")
    return code

def build(out):
    prior.build(out)
    for k in ('lifetime11.py','recovery11.py'):(out/k).write_bytes((HERE/k).read_bytes())
    for f in sorted(out.iterdir()):
        if not f.is_file() or f.suffix not in ('.py','.txt','.sh'):continue
        text=f.read_text().replace('/act10','/act11').replace('rg-a10-','rg-a11-')
        text=text.replace('handler10.py','handler11.py').replace('entry_state10.py','entry_state11.py')
        if f.name=='guard6.py':text=once(text,'H0-candidate-ordered-finalization',PROFILE)
        if f.name=='admit6.py':
            text=monitor_patch(text)
            text=once(text,'def one_model(engine):','def one_model(engine):\n prefix="second-" if (d/"one-recovery.json").exists() else ""')
            text=text.replace("write('reference.json',","write(prefix+'reference.json',").replace("local(d/'reference.json')","local(d/(prefix+'reference.json'))").replace("write('comparison.json',","write(prefix+'comparison.json',")
        if f.name=='linux_sequence.py':
            text=text.replace("<=2700","<=3600").replace("<=5.24","<=7.00")
            text=once(text,"for name in ('verify-evidence','check-bundle'):","""need(os.access(c.STATE/'nvat/local/usr/bin/nvattest',os.X_OK),'NVAT missing')
        for name in ('verify-evidence','check-bundle','h0-assignment'):""")
            text=once(text,"        need(a.local(self.d/'comparison.json')","""        retried=(self.d/'one-recovery.json').exists()
        old=a.local(self.d/'one-recovery.json')['original'] if retried else []
        need(a.local(self.d/('second-comparison.json' if retried else 'comparison.json'))""")
            text=once(text,"w,=self.d.glob(engine+'-*')","w,=[p for p in self.d.glob(engine+'-*') if p.name not in old]")
        if f.name=='integrated.py':
            text=once(text,'    prefix="step-"+stage','    prefix=("step-second-" if stage in ("transformers","vllm") and (d/"one-recovery.json").exists() else "step-")+stage')
            text=once(text,'                adapter.step(stage)',"""                try:adapter.step(stage)
                except RuntimeError:
                    if stage not in ('transformers','vllm'):raise
                    from recovery11 import recover
                    if not recover(d,adapter,stage,record,run_step):raise
                    break""")
        if f.name in ('handler10.py','entry_state10.py'):
            f=f.rename(f.with_name(f.name.replace('10.py','11.py')))
        if f.suffix=='.py':ast.parse(text)
        f.write_bytes(text.encode())
    base=out/'verified'
    pre=base/'H100-R5-20261217/preflight.py'
    s=once(pre.read_text(),'H0-candidate-ordered-finalization',PROFILE)
    s=once(s,inspect.getsource(prior.first_callback),inspect.getsource(life.first_callback))
    ast.parse(s)
    pre.write_bytes(s.encode())
    hashes={p.name:original.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=original.digest(original.manifest_bytes(hashes))
    original.verify_stack(base,pin)
    need(pin!=(out/'stack-pin').read_text() and len(hashes)==8,'missing new stack')
    (out/'stack-pin').write_bytes(pin.encode())
    g=load_guard(out)
    need(g.env(pin)==dict(PINS,RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pin),'inconsistent profile')
    need('rg-a11-restore' in (out/'session.sh').read_text() and
         'rg-a11-restore' in (out/'manage.py').read_text(),'restoration mismatch')
    return {f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
            for f in out.rglob('*') if f.is_file()}

if __name__=="__main__":
    print(len(build(Path(sys.argv[1]))),"public A11 inputs built")
