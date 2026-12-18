"""Private A3 replay at original report issuance. Never supplies live authorization."""
import base64, json, sys, datetime
from pathlib import Path
from reports import validate, verify, strict, sha, need

def replay(root,exe):
    results=[]
    for name in ("grant-66659e","withhold-46f81c"):
        w=root/name
        area=base64.b64decode(strict((w/"bundle").read_bytes())["TPM"]["Public"],validate=True)
        reference=strict((w/"external").read_bytes())
        need("000b"+sha(area)==reference["KeyName"] and area[-68:-66]==area[-34:-32]==b"\0\x20","TPM reference")
        point=(b"\x04"+area[-66:-34]+area[-32:]).hex()
        binding=reference["Binding"]
        items=[]
        verified=[]
        for kind in ("pre-T","post-T"):
            f=w/(kind+".json")
            t=strict(f.read_bytes())
            items.append(t)
            at=datetime.datetime.fromisoformat(t["status"]["signature"]["issuedAt"]).timestamp()
            v=verify(exe,f,w/"active",point,binding,historical_time=at)
            verified.append(dict(sha256=sha(f.read_bytes()),valid=v["valid"],compliant=v["authorized_and_compliant"]))
        s=items[0]["status"]
        numbers=[x["status"]["evidenceSequence"] for x in items]
        try:
            validate(items,s["podUID"],s["cgroupID"],s["monitorEpoch"],binding,numbers[-1])
            gap=False
        except ValueError as exc:
            need(str(exc)=="missing or extra report","unexpected reason")
            gap=True
        need(gap==(name=="grant-66659e") and verified[0]["compliant"] and verified[1]["compliant"]==(name=="grant-66659e"),"baseline mismatch")
        results.append(dict(control=name,pre_to_post=numbers,continuous_between_samples=not gap,replayed_at_issuance=verified))
    return dict(historical=True,hardware_qualification=False,results=results)
if __name__=="__main__":
    print(json.dumps(replay(Path(sys.argv[1]),Path(sys.argv[2])),indent=2))
