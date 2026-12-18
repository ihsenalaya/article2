"""Private A6 export. Omit host identifiers, credentials, command lines and raw environment."""
from datetime import datetime,timezone
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import guard6 as g

def derive(d,source):
    read=lambda p:json.loads(p.read_bytes())
    at=lambda t:datetime.fromtimestamp(t,timezone.utc).isoformat()
    raw=[json.loads(line) for line in (d/"events.jsonl").read_text().splitlines()]
    lease=read(d/"lease.json")
    g.need(lease["scope"]=="H0-act6" and not list(d.glob("*/pod-record")) and
           not list(d.glob('step-*')),"incorrect scope or missing attempts")
    events=[dict(at=x["at"],event=x["event"],**{k:x[k] for k in ("state","seconds","computeUSD") if k in x})
            for x in raw]
    screen=read(d/"host-proof.out")
    cache=read(d/"host-cache")
    g.need("workloads up" in (d/"activate-refresh.out").read_text() and
           "mode=enforce" in (d/"activate-refresh.out").read_text(),"rollout")
    g.need((d/"refresh-check.out").read_text().splitlines()==[
        "h0-manager True True False","h0-agent True True False"],"status change")
    g.need('UtilAcceptVsock' in (d/'main.err').read_text() and
           'accept4 failed 110' in (d/'main.err').read_text(),"missing socket evidence")
    names=("events.jsonl","main.err","activate.err","activate.out","activate-refresh.out","host-proof.out",
           "platform6.out","host-cache","independent-image.out","independent-model.out",
           "refresh-check.out","view.json","off","package.sha256","guard-active.json")
    files={f:g.digest((d/f).read_bytes()) for f in names}
    bodies={f.name:g.digest(f.read_bytes()) for f in source.iterdir() if f.is_file() and
            f.name in ("admit6.py","assets.tar","stack-pin","guard6.py","h0profile.py","activate.sh.txt","manage.py")}
    return dict(schema="H0-A6/1",profile=g.PROFILE,base="580163da67a27c8abceabc46e4314f7da2a665d5",
                events=events,guard=at(lease['deadline']),cap=at(lease['expires']),start=at(lease['start']),
                per_hour=lease['per_hour'],compute_cap=lease['usd'],view=read(d/'view.json'),
                platform=read(d/'platform6.out'),cache={k:cache[k] for k in ("v2","cc","model_checked","image")},
                hooks=screen,mode="enforce",config_refresh="same UID and spec, updated resourceVersion",
                local_failure="UtilAcceptVsock accept4 failed 110",private_sha256=files,staged_sha256=bodies,
                attempts=[],h0_complete=False,hardware_binding_verified=False)

if __name__=="__main__":
    print(json.dumps(derive(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
