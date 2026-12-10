"""Reappraise signed pilot receipts and join their cgroup identities to the applied policy snapshots."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
CAMP = HERE.parent.parent
RECORD = CAMP / "azure/qualification-20261209/mixed-roles-20261210T0740Z"
RAW = RECORD / "qualification/runtimeguard"
REPO = CAMP.parent.parent

def load_lines(name):
    return [json.loads(line) for line in (RAW / name).read_text().splitlines()]

def verify():
    subprocess.run(["sha256sum","-c",str(RECORD/"binary-sha256.txt")],cwd=REPO,check=True,stdout=sys.stderr)
    with tempfile.TemporaryDirectory() as work:
        result = Path(work)/"reappraisal.json"
        subprocess.run([sys.executable,CAMP/"scripts/replay_receipt_journal.py",
                        "--policy",RAW/"transition-policy-watch.jsonl","--evidence",RAW/"transition-evidence-watch.jsonl",
                        "--verdicts",RAW/"transition-verifier.jsonl","--verifier",REPO/"operator/bin/r1r2-verify-evidence",
                        "--public-key-file",RECORD/"transition-agent-public-key.hex","--identities",RAW/"mixed-role-workloads.json",
                        "--out",result],check=True)
        if result.read_bytes() != (RECORD/"signed-appraisal-replay.json").read_bytes():
            raise ValueError("signed appraisal disagreement")
    fixtures = {f["uid"]:f for f in json.loads((RAW/"mixed-role-workloads.json").read_text())}
    receipts = load_lines("transition-evidence-watch.jsonl")
    rows = []
    for v in load_lines("transition-verifier.jsonl"):
        if v.get("status") != "appraised":
            continue
        fixture = fixtures[v["pod_uid"]]
        pod = fixture["name"]
        snapshot = json.loads((RAW/f"{pod}-applied-policy.json").read_text())
        if snapshot["exit_code"] != 0:
            raise ValueError(f"{pod}: failed applied-policy observation")
        p = json.loads(snapshot["stdout"])
        e = receipts[v["evidence_line"]-1]["object"]["status"]
        binding, status = p["spec"]["binding"], p["status"]
        if (binding["podUID"] != fixture["uid"] or binding["decisionID"] != e["decisionID"]
                or fixture["worker"] != status["appliedNodeName"]
                or p["metadata"]["generation"] != e["policyGeneration"]
                or status["appliedPolicyGeneration"] != e["policyGeneration"]):
            raise ValueError(f"{pod}: applied-policy identity disagrees with signed receipt")
        ids = list(map(int,status["appliedCgroupIDs"]))
        signed, leaf = int(e["cgroupID"]),fixture["cgroup_id"]
        rows.append(dict(pod=pod,worker=fixture["worker"],pod_uid=fixture["uid"],decision=binding["decisionID"],
                         generation=e["policyGeneration"],evidence_line=v["evidence_line"],leaf_cgroup=leaf,
                         signed_cgroup=signed,applied_cgroups=" ".join(map(str,ids)),signed_is_leaf=signed==leaf,
                         leaf_in_policy=leaf in ids,signed_in_policy=signed in ids,signature_valid=v["verdict"]["valid"],
                         authorized_and_compliant=v["verdict"]["authorized_and_compliant"],conformance=e["conformance"]))
    if {r["pod_uid"] for r in rows} != set(fixtures):
        raise ValueError("incomplete Pod coverage")
    return rows

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    args = parser.parse_args()
    rows = verify()
    with args.out.open("x",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=rows[0],lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
