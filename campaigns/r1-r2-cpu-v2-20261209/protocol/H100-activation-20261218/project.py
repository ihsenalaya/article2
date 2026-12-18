"""Produce a limited disclosure record from a protected installation directory."""
from pathlib import Path
import hashlib
import json
import sys


def project(root):
    def data(name):
        return json.loads((root/name).read_bytes())
    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    events = [json.loads(row) for row in (root/"events.jsonl").read_text().splitlines()]
    signals = [{"event":x["event"], "at":x["at"], **{k:x[k] for k in
                ("rc","state","seconds","computeUSD","guard","cap","local","may_release","certified","fresh_quote")
                if k in x}} for x in events]
    steps = dict((s["event"], s) for s in signals)
    fields = ("installer.sh","transfer.out","install.out","transport.out","inventory.out",
              "identify.out","provision.out","verify.out","record-public-name.out","events.jsonl")
    hashes = {name:sha(root/name) for name in fields if (root/name).is_file()}
    facts = {}
    if steps.get("inventory",{}).get("rc")==0:
        item = data("inventory.out")
        pin = data("pin.json")
        import base64
        facts["pcr_continuity"] = pin["Composite"]==item["Composite"]
        facts["ak_continuity"] = pin["AKHash"]==hashlib.sha256(base64.b64decode(item["AK"])).hexdigest()
    if steps.get("external-identify",{}).get("rc")==0:
        facts["signature_bound_hcl"] = data("identify.out")["signed_hcl"] is True
    if steps.get("external-verify",{}).get("rc")==0:
        v = data("verify.out")
        facts.update(certified=v["certified"],fresh_quote=v["quote"],may_release=v["may_release"])
    return dict(events=signals, evidence_sha256=hashes, facts=facts,
                disclosure="Private records required to verify original signatures",
                device_inference=0, e10=0, authorization=False)


if __name__=="__main__":
    print(json.dumps(project(Path(sys.argv[1])),indent=2,sort_keys=True))
