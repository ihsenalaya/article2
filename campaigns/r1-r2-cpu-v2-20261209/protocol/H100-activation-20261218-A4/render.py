"""Generate two held H0 Pod templates. No API calls or credentials."""
import hashlib
import json
from pathlib import Path
import re
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"H100-R7-20261217/environment"))
from package_h0 import inference_plan

def render(engine,node,python,dispatch_hash):
    dispatch=HERE.parent/"H100-activation-20261218/dispatch.py"
    if hashlib.sha256(dispatch.read_bytes()).hexdigest()!=dispatch_hash:
        raise ValueError("unapproved dispatch binary")
    if engine not in ("transformers","vllm") or not re.fullmatch("[a-z0-9][a-z0-9.-]{0,62}",node):
        raise ValueError("scope")
    if not re.fullmatch(r"/(?:usr/bin|usr/local/bin|opt/venv/bin)/python3(?:\.[0-9]+)?",python):
        raise ValueError("supply the verified absolute in-image interpreter")
    obj=inference_plan(engine)
    pod=obj["spec"]
    pod["nodeName"]=node
    app,=pod["containers"]
    client="/opt/rg-dispatch.py"
    app["command"]=[python,"-I","-B",client]
    for name,src,dst,kind in [("control","/run/rg-h0/launch","/run/rg-session","Directory"),
        ("dispatch","/opt/runtimeguard/h100/dispatch.py",client,"File")]:
        pod["volumes"].append(dict(name=name,hostPath=dict(path=src,type=kind)))
        app["volumeMounts"].append(dict(name=name,mountPath=dst,readOnly=True))
    return obj

if __name__=="__main__":
    # Explicit, fresh per-session values from the host and image inventory.
    result=render(*sys.argv[1:])
    print(json.dumps(result,indent=2,sort_keys=True))
