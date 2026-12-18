"""Apply a separate negative-only stack to an unused, pristine generated A11 directory.

Never run against a positive stack or an allocated workload.
"""
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import overlay
import e10_workload as w

def apply(out):
    out=Path(out)
    changed=overlay.apply(out)
    tree=out/"verified"
    model=tree/"H100-R3-20261217"/"model_adapter.py"
    pre=tree/"H100-R5-20261217"/"preflight.py"
    code=overlay.once(model.read_text(),"user = Recipient(expected, signer, key, classify_ready)",
                     "user = NegativeRecipient(expected, signer, key, classify_ready)")
    code=overlay.once(code,"    while not user.closed:", "    while not user.closed and not user.sealed:")
    code=overlay.once(code,"    return sentinel\n",
        "    global _negative\n"
        "    insist(user.sealed and user.position==3 and user.classify_one is None,'not sealed')\n"
        "    _negative=user\n"
        "    return sentinel\n")
    code+="\n"+(HERE.parent/"witness_stimulus.py").read_text()+"\n"+(HERE/"negative_guest.py").read_text()
    overlay.write(model,code)
    overlay.edit(pre,(
        "        print('H0 awaiting retirement '+marker+'\\n'+line,flush=True)\n        while not received:",
        "        print('H0 awaiting retirement '+marker+'\\n'+line,flush=True)\n"
        "        model_adapter.negative_after_engine(until,lambda: received)\n"
        "        while not received:"))
    hashes={p.name:overlay.digest(p.read_bytes()) for p in tree.glob("*/*") if p.name!="continuity.py"}
    w.insist(len(hashes)==8,"unexpected negative stack")
    (out/"stack-pin").write_bytes(w.sha(hashes).encode())
    for item in (model,pre,out/"stack-pin"):
        changed[item.relative_to(out).as_posix()]=overlay.digest(item.read_bytes())
    return changed

if __name__=="__main__":
    print(json.dumps(apply(sys.argv[1]),sort_keys=True))
