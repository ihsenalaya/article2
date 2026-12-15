"""One unprivileged external appraisal. Only public inputs cross stdin."""
import json,sys,tempfile,time,os
from pathlib import Path
from appraise_evidence import verify
assert os.geteuid()!=0
base=Path(__file__).resolve().parent
key=(base/'public.hex').read_text().strip()
obj,p=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as work:
    start=time.monotonic_ns();now=time.time_ns()
    verdict,rc,_=verify(base/'verify-evidence',key,Path(work),obj,p,now//10**9)
    print(json.dumps(dict(start=start,now=now,end=time.monotonic_ns(),rc=rc,verdict=verdict)))
