"""Verify the first guarded request in closed private D10 and N10 attempts.

Only the original proof of possession, vTPM companion and signed T are
checked here. Replaying under the P1 verifier does not issue a key, certify
new hardware or establish that a historical P included owner requirements.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from attestation import need, obj, raw, sha, strict
from lot import P1_VERIFIER, _native, _verifier


def replay(state, binary):
    binary = _verifier(binary)
    folders = obj(state/"e10-d10-build/env")["PYTHONPATH"].split(":")
    sys.path.extend(folders)
    import live_gate
    rows = []
    plans = {
        "e10-d10": ["D3-F-valid-06-R1"] + [f"D3-F-valid-{i:02}" for i in range(7, 11)],
        "e10-n10": [f"D1-F-violation-{i:02}" for i in range(1, 11)],
    }
    for source, slots in plans.items():
        seen = set()
        for slot in slots:
            root = state/source
            name = obj(root/(slot+".verified"))["folder"]
            need(Path(name).name == name and name.startswith("vllm-") and name not in seen)
            seen.add(name)
            folder = root/name
            service, tx = folder/"e10-broker", folder/"transaction"
            ctx, tip = obj(tx/"expected"), obj(tx/"begin-01")
            cert = obj(service/"enrollment.json")
            q, reply = obj(service/"000.request"), obj(service/"000.reply")["reply"]
            need(q["arm"] == "guard" and q["lot"] == q["sequence"] == 1)
            need(reply["delivered"] is True and reply["verdict"]["reason"] == "grant")
            _native(folder, live_gate.c2, ctx, cert["enrollment"], q, tip, obj(service/"host-000.json"),
                    obj(service/"000.possession")["signature"], reply["verdict"])
            report, = (folder/"archive").glob(f"*/{tip['tip']:020}.published.json")
            receipt = obj(report.with_name(f"{tip['tip']:020}.verified"))
            need(sha(raw(report)) == receipt["raw"] == tip["sha"])
            command = [binary, "-evidence-file", report, "-policy-file", folder/"active",
                       "-p256-public-hex", cert["point"], "-trust-binding-sha256",
                       cert["enrollment"]["binding"], "-max-age", "15s",
                       "-max-authorization-age", "15s", "-now-unix", str(receipt["received"])]
            result = subprocess.run(command, capture_output=True, timeout=8)
            need(result.returncode == 0)
            checked = strict(result.stdout)
            need(checked["valid"] is checked["authorized_and_compliant"] is True)
            need(all(item["passed"] is True for item in checked["checks"]))
            rows.append(dict(slot=slot, source=source, lot=1, report_sha256=receipt["raw"],
                             report_sequence=tip["tip"], valid=True, authorized_and_compliant=True,
                             recipient_possession=True, companion_signature=True))
    need(len(rows) == len({row["report_sha256"] for row in rows}) == 15)
    return dict(scope="D10 and N10 at private receipt time", formal_P1_attempts=0,
                verifier_sha256=P1_VERIFIER, verified=len(rows), observations=rows)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("state", type=Path)
    cli.add_argument("verifier", type=Path)
    args = cli.parse_args()
    print(json.dumps(replay(args.state.absolute(), args.verifier), sort_keys=True, indent=2))
