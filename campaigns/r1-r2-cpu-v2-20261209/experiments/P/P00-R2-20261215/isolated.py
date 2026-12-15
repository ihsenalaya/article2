"""One unprivileged external appraisal. Only public inputs cross stdin."""
import json,sys,tempfile,time,os
from pathlib import Path
import subprocess
assert os.geteuid()!=0
base=Path(__file__).resolve().parent
key=(base/'public.hex').read_text().strip()
obj,p=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as work:
    start=time.monotonic_ns();now=time.time_ns()
    folder=Path(work)
    (folder/'evidence.json').write_text(json.dumps(obj))
    (folder/'policy.json').write_text(json.dumps(p))
    args=['--evidence-file','evidence.json','--policy-file','policy.json','--public-key-hex',key,'--now-unix',str(now//10**9)]
    result=subprocess.run([base/'verify-evidence',*args],cwd=work,capture_output=True,text=True,timeout=30)
    print(json.dumps(dict(start=start,now=now,end=time.monotonic_ns(),rc=result.returncode,options=args,
         stdout=result.stdout,stderr=result.stderr,verdict=json.loads(result.stdout))))
