"""Offline replay of QCPU local observations, using original verification times."""
from collections import Counter
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent/"scripts"))
from appraise_evidence import evidence_policy_key, policy_key, record_chain, verify

def require(test, reason):
    if not test:
        raise ValueError(reason)


def read(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def inspect(root, verifier, work):
    result = json.loads((root/"result.json").read_text())
    policy, evidence, log = [read(root/(name+".jsonl")) for name in ("policy","evidence","verdicts")]
    for rows in [policy, evidence]:
        require(rows[0]["type"] == "LIST_START" and rows[-1]["type"] == "COLLECTION_STOPPED",
                "Incomplete stream")
        require(not any(x["type"] in ("WATCH_GAP","WATCH_ERROR","COLLECTION_STOPPED") for x in rows[:-1]),
                "Discontinuous stream")
    key = (root/"public.hex").read_text().strip()
    ns, uid, name = result["namespace"], result["uid"], result["name"]
    expected = set()
    other = 0
    for i, event in enumerate(evidence,1):
        obj = event.get("object")
        if not obj or not obj.get("status",{}).get("signature",{}).get("payloadDigest"):
            continue
        if obj["spec"]["policyRef"]["namespace"] == ns:
            expected.add(i)
        else:
            other += 1
    seen, chain = set(), {}
    for entry in log[1:-1]:
        if entry.get("status") == "unsigned":
            continue
        require(entry.get("status") == "appraised","Unappraised observation")
        line = entry["evidence_line"]
        require(line in expected and line not in seen, "Unexpected or repeated signed observation")
        seen.add(line)
        obj = evidence[line-1]["object"]
        index = entry["matching_policy_line"]
        require(1 <= index <= len(policy), "Invalid policy index")
        pol = policy[index-1]["object"]
        s = obj["status"]
        require(s["evidenceMode"] == "simulated" and pol["spec"]["enforcementMode"] == "audit",
                "Mode differs")
        require(evidence_policy_key(obj) == policy_key(pol) and pol["metadata"]["name"] == name,
                "Policy mismatch")
        require(s["podUID"] == uid == pol["spec"]["binding"]["podUID"] == entry["pod_uid"],
                "Unexpected pod UID")
        require(s["decisionID"] == pol["spec"]["binding"]["decisionID"] and
                obj["spec"]["nodeName"] == pol["spec"]["binding"]["nodeIdentity"], "Wrong binding")
        require(entry["evidence_sequence"] == s["evidenceSequence"] and
                entry["payload_digest"] == s["signature"]["payloadDigest"] and
                not record_chain(dict(entry), obj, chain), "Chain mismatch")
        require(any(str(s["cgroupID"]) in map(str,r.get("object",{}).get("status",{}).get("appliedCgroupIDs",[]))
                    for r in policy if r.get("object") and policy_key(r["object"]) == policy_key(pol)),
                "Unconfirmed cgroup")
        verdict, code, _ = verify(verifier,key,work,obj,pol,entry["verification_started_unix_ns"]//10**9)
        require(code == entry["verifier_exit"] == 0 and verdict == entry["verdict"], "Replayed verdict differs")
        require(verdict["valid"] and verdict["authorized_and_compliant"], "Negative verdict")
    require(expected and seen == expected, "Missing signed observations")
    summary = log[-1]
    require(summary == result["summary"] and summary["complete"] and
            summary["appraised"] == summary["accepted"] == result["valid_and_authorized"] == len(seen) and
            summary["watch_rows"] == {"policy":len(policy),"evidence":len(evidence)}, "Summary differs")
    return dict(uid=uid, name=name, signed_in_scope=len(seen), signed_other_namespaces=other)


def historical():
    path = ROOT.parent/"formal/block1-direct-a1"
    counts = Counter()
    pairs = set()
    for f in sorted(path.glob("export-*/qualification/trial-*/runtimeguard/transition-verifier.jsonl")):
        evidence = read(f.with_name("transition-evidence-watch.jsonl"))
        for row in read(f):
            if row.get("status") != "matching_policy_missing":
                continue
            obj = evidence[row["evidence_line"]-1]["object"]
            ref = obj["spec"]["policyRef"]
            counts["missing"] += 1
            if not obj["status"].get("decisionID"):
                counts["absent_decision_id"] += 1
            elif obj["status"]["decisionID"] != ref["namespace"]+"/"+ref["name"]:
                counts["inconsistent_reference"] += 1
                pairs.add(f.parts[-3])
    return dict(counts, trial_labels=len(pairs))


def main():
    verifier = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        runs = [inspect(ROOT/"local"/i,verifier,Path(work)) for i in ("1","2")]
    require(len({x["uid"] for x in runs}) == len({x["name"] for x in runs}) == 2, "Reused identity")
    print(json.dumps(dict(local_audit=runs,historical=historical()),indent=2))


if __name__ == "__main__":
    main()
