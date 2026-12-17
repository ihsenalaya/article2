"""Project a private external NVAT GPU result onto the public evidence schema."""
from pathlib import Path
import base64, hashlib, json, sys

def need(ok):
    if not ok:
        raise ValueError("unexpected evidence or NVAT claim")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def summarize(req, response, controls):
    requests, res, mutations = (json.loads(p.read_bytes()) for p in (req, response, controls))
    need(len(requests) == len(res["claims"]) == 1 and res["result_code"] == 0)
    record, claims = requests[0], res["claims"][0]
    report = base64.b64decode(record["evidence"], validate=True)
    need(report[4:36] == bytes.fromhex(record["nonce"]) and record["arch"] == "HOPPER")
    public = dict(verifier="NVAT 2.1.0 local outside guest", result_code=res["result_code"],
                  report_sha256=sha(report), private_response_sha256=sha(response.read_bytes()),
                  remote_token=False, pod_binding=False, chains={})
    for key, expected in (("measres","success"), ("dbgstat","disabled"), ("secboot",True),
                          ("x-nvidia-gpu-driver-version","595.91.07")):
        need(claims[key] == expected)
        public[key] = claims[key]
    prefix = "x-nvidia-gpu-"
    for target in ("attestation-report","driver-rim","vbios-rim"):
        name = prefix + target
        chain = claims[name + "-cert-chain"]
        item = {}
        for check, want in (("status","valid"), ("ocsp-status","good"),
                            ("ocsp-nonce-matches",True), ("ocsp-response-valid",True)):
            val = chain["x-nvidia-cert-" + check]
            need(type(val) is type(want) and val == want)
            item[check] = val
        checks = ["signature-verified"]
        if target == "attestation-report":
            checks += ["nonce-match", "cert-chain-fwid-match"]
        else:
            checks += ["version-match","measurements-available","fetched"]
            item["schema_field_present"] = name + "-schema-validated" in claims
        for key in checks:
            need(claims[name + "-" + key] is True)
            item[key] = True
        public["chains"][target] = item
    need([(m["case"],m["code"]) for m in mutations] == [("nonce",504), ("signature",508)])
    need(all(m["exit"] != 0 for m in mutations))
    public["mutations"] = [{k:m[k] for k in ("case","code","exit")} for m in mutations]
    return public

if __name__ == "__main__":
    print(json.dumps(summarize(*map(Path,sys.argv[1:])), indent=2, sort_keys=True))
