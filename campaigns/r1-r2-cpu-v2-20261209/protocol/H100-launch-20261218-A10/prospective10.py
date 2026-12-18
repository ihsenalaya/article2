"""Prospective lifecycle fix. It did not run on the H100 in A10."""
import ast,hashlib,inspect,json,os,signal,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import assemble10 as a
from assemble import once
from prospective import wait_for_retirement

def first_callback():
    """Install before the engine. Interpreter callbacks execute in reverse registration order."""
    import atexit,sys
    if 'torch' in sys.modules or 'vllm' in sys.modules:
        raise RuntimeError('exit observer installed too late')
    failed=[]
    default=sys.unraisablehook
    def report(info):
        failed.append(True)
        default(info)
    sys.unraisablehook=report
    pending=[]
    def final():
        if not pending:return
        if failed:
            print('H0 held during finalization',flush=True)
            return
        wait_for_retirement(pending[0],limit=30)
    atexit.register(final)
    def stage(response):
        if pending:raise RuntimeError('duplicate output')
        line=json.dumps(response,allow_nan=False)
        pending.append(json.loads(line))
        print('H0 staged '+line,flush=True)
        return dict(pending_h0_checkpoint=hashlib.sha256(line.encode()).hexdigest())
    return stage

def build(out):
    a.build(out)
    base=out/'verified'
    pre=base/'H100-R5-20261217/preflight.py'
    label='H0-candidate-ordered-finalization'
    for f in (pre,out/'guard6.py'):
        f.write_bytes(once(f.read_text(),a.PROFILE,label).encode())
    code=once(pre.read_text(),'def dispatch(',inspect.getsource(first_callback)+'\ndef dispatch(')
    code=once(code,'    return wait_for_retirement(register_result(',
              '    stage=first_callback()\n    return stage(register_result(')
    ast.parse(code)
    pre.write_bytes(code.encode())
    controller=out/'admit6.py'
    q=once(controller.read_text(),"   saveb(w/'result',result)","""   saveb(w/'result',result)
   require(logs.splitlines().count(b'H0 staged '+result)==1,'changed output during teardown')
   require(logs.splitlines().count(json.dumps({'pending_h0_checkpoint':sha(result)}).encode())==1,'missing staged result')""")
    # Retain postflight evidence even when the full stream is inadmissible.
    # A diagnostic receipt cannot overrule the exception raised by verify_tail.
    q=once(q," verify_tail(w,tip)\n binding10.finish(assignment_control,w,result_attestation)", """ try:
  verify_tail(w,tip)
 except Exception:
  saveb(w/'failed-retirement',traceback.format_exc().encode())
  try:
   if (w/'result-boundary.json').exists():
    sub=w/'postflight'
    initial=local(w/'verifier')['Session']
    facts=local(sub/'cuda')
    ctx=binding10.derive(initial,facts,(sub/'salt').read_bytes())
    require(ctx==local(sub/'session'),'different postflight')
    result_attestation(sub,local(w/'mapping'),initial['Assignment'],ctx)
  except Exception:
   saveb(w/'failed-appraisal',traceback.format_exc().encode())
  raise
 binding10.finish(assignment_control,w,result_attestation)""")
    ast.parse(q)
    controller.write_bytes(q.encode())
    hashes={p.name:a.original.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=a.original.digest(a.original.manifest_bytes(hashes))
    a.original.verify_stack(base,pin)
    if pin==(out/'stack-pin').read_text():raise ValueError('unchanged stack')
    (out/'stack-pin').write_bytes(pin.encode())
    return pin

if __name__=='__main__':print(build(Path(sys.argv[1])))
