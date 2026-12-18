"""Prospective H0 teardown handshake. Offline only. Never applied to the A9 record."""
import ast,hashlib,sys,inspect,json,signal,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import assemble9 as a
from assemble import once
from guard6 import need

LABEL='H0-candidate-observed-retirement'

def wait_for_retirement(result,limit=20):
    """Emit the unaltered output once, then await the orchestrator's normal Pod termination."""
    import signal
    received=False
    def terminating(signum,frame):
        nonlocal received
        received=True
    line=json.dumps(result,allow_nan=False)
    marker=hashlib.sha256(line.encode()).hexdigest()
    old=signal.signal(signal.SIGTERM,terminating)
    try:
        until=time.monotonic()+limit
        print('H0 awaiting retirement '+marker+'\n'+line,flush=True)
        while not received:
            left=until-time.monotonic()
            if left<=0:
                raise TimeoutError('no retirement signal')
            time.sleep(min(left,.05))
    finally:
        signal.signal(signal.SIGTERM,old)
    # This status is never accepted as a numerical answer or authorization.
    return dict(termination_signal=True,result_sha256=marker)

def witness(raw,uid,container):
    pod=json.loads(raw)
    status,=pod['status']['containerStatuses']
    if (pod['metadata']['uid']!=uid or pod['metadata'].get('deletionTimestamp')
        or status.get('restartCount')!=0 or status['containerID'].split('://')[-1]!=container.split('://')[-1]
        or 'running' not in status['state']):
        raise ValueError('worker exited or identity changed at checkpoint')

def build(out):
    a.build(out)
    g=out/'guard6.py'
    pre=out/'verified/H100-R5-20261217/preflight.py'
    for f in (g,pre):
        text=once(f.read_text(),a.PROFILE,LABEL)
        f.write_bytes(text.encode())
    code=once(pre.read_text(),'    return h0._sentinel(action.split("-")[1],path)',
        '    return wait_for_retirement(h0._sentinel(action.split("-")[1],path))')
    code=once(code,'def dispatch(',inspect.getsource(wait_for_retirement)+'\ndef dispatch(')
    ast.parse(code)
    pre.write_bytes(code.encode())
    controller=out/'admit6.py'
    text=once(controller.read_text(),'def monitor(',inspect.getsource(witness)+'\ndef monitor(')
    text=once(text,'   fence.mark(','''   require(logs.splitlines().count(b'H0 awaiting retirement '+sha(result).encode())==1,'wrong response marker')
   def observe_state(label):
    raw=kub('-n rg-h0 get pod '+pod+' -o json')
    saveb(w/label,raw)
    witness(raw,record['uid'],o['ContainerID'])
   observe_state('checkpoint-start')
   fence.mark(''')
    text=once(text,"   note('result-fenced',","""   observe_state('checkpoint-finish')
   require(time.time()<min(last['Body']['Expires'],hard,attested+50),'late confirmation')
   note('result-fenced',""")
    ast.parse(text)
    controller.write_bytes(text.encode())
    base=out/'verified'
    hashes={p.name:a.original.digest(p.read_bytes()) for p in base.glob('*/*') if p.name!='continuity.py'}
    pin=a.original.digest(a.original.manifest_bytes(hashes))
    a.original.verify_stack(base,pin)
    need(pin!=(out/'stack-pin').read_text(),'unchanged stack')
    (out/'stack-pin').write_bytes(pin.encode())
    return pin

if __name__=='__main__':
    if sys.argv[1:]==['--dummy']:
        wait_for_retirement(dict(engine="simulation",labels=[]),limit=2)
    else:
        print(build(Path(sys.argv[1])))
