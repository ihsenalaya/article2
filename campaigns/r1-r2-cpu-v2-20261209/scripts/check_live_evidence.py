#!/usr/bin/env python3
"""Capture and appraise real local evidence with the unchanged freshness limit."""
import datetime
import json
from pathlib import Path
import subprocess
import time

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
context = "kind-runtimeguard-r1r2-20261209"
out = HERE/"local/raw"/datetime.datetime.now(datetime.timezone.utc).strftime("evidence-%Y%m%dT%H%M%SZ")
out.mkdir()
keys = sorted((HERE/"local/raw").glob("*/agent-public-key.txt"))
pub = keys[-1].read_text().strip()
deadline = time.monotonic()+70
attempt = 0
while time.monotonic() < deadline:
    attempt += 1
    folder = out/f"attempt-{attempt:03d}"
    folder.mkdir()
    t0 = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for kind, ns, name in (("runtimeplacementevidence", "aiops-system", "evidence"),
                           ("runtimesecuritypolicy", "runtimeguard-validation", "policy")):
        r = subprocess.run(["kubectl", "--context", context, "-n", ns, "get", kind, "kind-smoke", "-o", "json"], text=True, capture_output=True, check=True)
        (folder/(name+".json")).write_text(r.stdout)
    command = [str(ROOT/"operator/bin/r1r2-verify-evidence"), "--evidence-file="+str(folder/"evidence.json"),
               "--policy-file="+str(folder/"policy.json"), "--public-key-hex="+pub]
    r = subprocess.run(command, capture_output=True, text=True)
    (folder/"verdict.json").write_text(r.stdout)
    (folder/"receipt.json").write_text(json.dumps(dict(received_start=t0, received_end=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        command=command, exit_code=r.returncode, stderr=r.stderr), indent=2)+"\n")
    print(f"attempt={attempt} verifier_exit={r.returncode}", flush=True)
    if r.returncode == 0:
        (out/"status.json").write_text(json.dumps(dict(status="fresh_signed_evidence_verified", formal=False,
            attempts=attempt, freshness_limit_seconds=15, authorized_and_compliant=json.loads(r.stdout)["authorized_and_compliant"]), indent=2)+"\n")
        break
    time.sleep(2)
else:
    raise SystemExit("No evidence passed the unchanged verifier within 70 seconds; every attempt retained")
