"""One local writer abstraction. Remote transport must push and read back a SHA.
The offline adapters only write temporary test data.
"""
import json,os
from supervisor import locked
from policy_s import require
def record(file,row):
    with file.open('a') as f:
        print(json.dumps(row,sort_keys=True),file=f,flush=True)
        os.fsync(f.fileno())
def export(private,transport,clock,*,slot,closed,incident=False):
    require(closed,'no open fragment')
    with locked(private/'publisher.lock'):
        queue=private/'queue.jsonl'
        record(queue,dict(event='enqueued',slot=slot,incident=incident,utc=clock()))
        sha=transport.stage_closed(slot)
        require(len(sha)==40 and all(c in '0123456789abcdef' for c in sha),'commit')
        transport.push(sha)
        require(transport.read_back()==sha and transport.integrity(sha),'remote verification')
        now=int(clock())
        previous=int((private/'latest').read_text())
        record(queue,dict(event='confirmed',slot=slot,sha=sha,utc=now))
        tmp=private/'latest.next'
        tmp.write_text(str(now))
        tmp.replace(private/'latest')
        require(0<=now-previous<3600,'publication gap')
        return sha
