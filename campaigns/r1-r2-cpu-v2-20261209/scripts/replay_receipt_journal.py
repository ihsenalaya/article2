#!/usr/bin/env python3
"""Reappraise scoped live receipt verdicts at their original verification time."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tempfile

from appraise_evidence import evidence_policy_key, policy_key, read_journal, verify
from follow_evidence import OBJECT_EVENTS


def replay(args):
    policies = dict(read_journal(args.policy))
    receipts = dict(read_journal(args.evidence))
    fixtures = {row["uid"]: row for row in json.loads(args.identities.read_text())}
    key = args.public_key_file.read_text().strip()
    verifier = args.verifier.resolve(strict=True)
    meta = None
    counts = Counter()
    accepted_uids = set()
    seen = set()
    namespace = None
    with tempfile.TemporaryDirectory() as work:
        for _, row in read_journal(args.verdicts):
            if row["event"] == "live_verifier_started":
                namespace = row["policy_namespace"]
            if row["event"] == "journal_summary":
                meta = row
            if row.get("status") != "appraised":
                continue
            index = row["evidence_line"]
            if index in seen:
                raise ValueError(f"Duplicate verdict for receipt {index}")
            seen.add(index)
            evidence = receipts[index]["object"]
            policy = policies[row["matching_policy_line"]]["object"]
            uid = row["pod_uid"]
            fixture = fixtures[uid]
            evidence_status = evidence["status"]
            if (evidence_policy_key(evidence) != policy_key(policy) or evidence_status["podUID"] != uid
                    or policy["spec"]["binding"]["podUID"] != uid or evidence["spec"]["nodeName"] != fixture["worker"]
                    or evidence_status["signature"]["payloadDigest"] != row["payload_digest"]):
                raise ValueError(f"Policy or receipt identity disagrees at line {index}")
            verdict, status, _ = verify(verifier, key, Path(work), evidence, policy,
                                        row["verification_started_unix_ns"] // 10**9)
            if verdict != row["verdict"] or status != row["verifier_exit"]:
                raise ValueError(f"Cryptographic replay disagrees at line {index}")
            counts["appraised"] += 1
            counts["accepted" if verdict["valid"] else "rejected"] += 1
            if verdict["valid"]:
                accepted_uids.add(uid)
            exact = int(evidence_status["cgroupID"]) == fixture["cgroup_id"]
            counts["leaf_cgroup" if exact else "other_cgroup"] += 1
            counts[f"conformance_{evidence_status['conformance']}"] += 1
    expected = {index for index, row in receipts.items() if row["type"] in OBJECT_EVENTS
                and evidence_policy_key(row["object"])[0] == namespace
                and row["object"].get("status", {}).get("signature", {}).get("payloadDigest")}
    if (meta is None or not namespace or meta["appraised"] != counts["appraised"]
            or meta["accepted"] != counts["accepted"] or seen - expected
            or meta["watch_rows"] != {"evidence": len(receipts), "policy": len(policies)}):
        raise ValueError("The replay lacks a consistent complete verifier output record")
    return {"journal_complete": meta["complete"] and seen == expected,
            "counts": dict(counts), "signed_receipts_without_verdict": sorted(expected - seen),
            "accepted_pod_uids": sorted(accepted_uids)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("policy", "evidence", "verdicts", "verifier", "public-key-file", "identities", "out"):
        parser.add_argument(f"--{argument}", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args)
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
