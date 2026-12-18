"""One output and one finalization acknowledgement per protected application."""
import hashlib,json,os,sys,time
from pathlib import Path

def first_callback():
    """Register before engine initialization so that Python finalizers run under D."""
    import atexit,sys,signal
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
        try:
            if failed:raise RuntimeError('unraisable failure')
            sys.stdout.flush()
            sys.stderr.flush()
            receipt=wait_for_retirement(pending[0],limit=30)
            if not receipt['termination_signal']:raise RuntimeError('no termination request')
            msg=b'H0 retired '+receipt['result_sha256'].encode()+b'\n'
            if os.write(1,msg)!=len(msg):raise RuntimeError('short acknowledgement')
            # All later-registered model callbacks already ran. Do not start a
            # second interpreter teardown after the signed policy is withdrawn.
            os._exit(0)
        except BaseException:
            try:os.write(2,b'H0 held during finalization\n')
            finally:os._exit(75)
    atexit.register(final)
    def stage(response):
        if pending:raise RuntimeError('duplicate output')
        line=json.dumps(response,allow_nan=False)
        marker=hashlib.sha256(line.encode()).hexdigest()
        print('H0 staged '+line,flush=True)
        end=time.monotonic()+25
        while not Path('/run/rg-session/result-observed').is_file():
            if time.monotonic()>=end:raise TimeoutError('no device witness')
            time.sleep(.05)
        if Path('/run/rg-session/result-observed').read_text()!=marker:
            raise ValueError('observation for a different result')
        pending.append(json.loads(line))
        return dict(pending_h0_checkpoint=marker)
    return stage

def ordered(log,result):
    marker=hashlib.sha256(result).hexdigest()
    lines=log.splitlines()
    expected=[b'H0 staged '+result,json.dumps({'pending_h0_checkpoint':marker}).encode(),
              b'H0 awaiting retirement '+marker.encode(),result]
    if not all(lines.count(x)==1 for x in expected):
        raise ValueError('missing or duplicate marker')
    positions=[lines.index(x) for x in expected]
    if positions!=sorted(positions):raise ValueError('out-of-order result')
    for prefix in (b'H0 staged ',b'{"pending_h0_checkpoint"',b'H0 awaiting retirement ',b'{"engine"'):
        if sum(line.startswith(prefix) for line in lines)!=1:raise ValueError('ambiguous result')

def validate_stop(raw,result):
    expected=b'H0 retired '+hashlib.sha256(result).hexdigest().encode()
    records=[]
    for line in raw.splitlines():
        fields=line.split(b' ',3)
        if len(fields)!=4:continue
        if fields[1:3]==[b'stdout',b'F'] and fields[3].startswith(b'H0 retired '):
            records.append(fields[3])
        if b'H0 held' in line or b'Traceback (most recent call last)' in line:
            raise ValueError('exit error')
    if records!=[expected]:raise ValueError('missing or multiple retirement receipts')
