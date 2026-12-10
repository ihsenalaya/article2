#!/usr/bin/env python3
"""Replay the existing verifier against each signed revision at its receipt time."""
import argparse
import datetime
import json
from pathlib import Path
import subprocess
import tempfile


def read_journal(filename):
    with filename.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream, 1):
            yield index, json.loads(line)


def policy_key(obj):
    spec, meta = obj["spec"], obj["metadata"]
    return (meta.get("namespace", ""), meta["name"], meta["generation"],
            spec.get("derivation", {}).get("policyHash", ""))


def receipt_fields(index, event):
    obj = event["object"]
    status = obj.get("status", {})
    signature = status.get("signature", {})
    return {"event": "appraisal", "evidence_line": index,
            "received_utc": event["received_utc"], "watch_type": event["type"],
            "resource_version": obj["metadata"].get("resourceVersion"), "pod_uid": status.get("podUID"),
            "monitor_epoch": status.get("monitorEpoch"), "evidence_sequence": status.get("evidenceSequence"),
            "issued_at": signature.get("issuedAt"), "authorization_state": status.get("authorizationState"),
            "conformance": status.get("conformance"), "payload_digest": signature.get("payloadDigest"),
            "drop_count": status.get("dropCount"),
            "events_dropped_since_last_evidence": status.get("eventsDroppedSinceLastEvidence")}


def evidence_policy_key(obj):
    ref, status = obj["spec"]["policyRef"], obj.get("status", {})
    return ref.get("namespace", ""), ref["name"], status.get("policyGeneration"), status.get("policyHash")


def record_chain(record, obj, last_sequence):
    identity = (obj["metadata"].get("uid"), record["pod_uid"], record["monitor_epoch"])
    previous = last_sequence.get(identity)
    sequence, digest = record["evidence_sequence"], record["payload_digest"]
    gap = (previous is not None and previous != (sequence, digest)
           and (sequence != previous[0] + 1 or obj["status"].get("previousEvidenceDigest") != previous[1]))
    if gap:
        record["sequence_or_chain_gap"] = True
    if isinstance(sequence, int):
        last_sequence[identity] = (sequence, digest)
    return gap


def verify(verifier, public_key, work, obj, policy, now_unix):
    evidence_file = work / "evidence.json"
    policy_file = work / "policy.json"
    evidence_file.write_text(json.dumps(obj))
    policy_file.write_text(json.dumps(policy))
    completed = subprocess.run(
        [str(verifier), "--evidence-file", str(evidence_file), "--policy-file", str(policy_file),
         "--public-key-hex", public_key, "--now-unix", str(now_unix)],
        capture_output=True, text=True, timeout=30, check=False,
    )
    try:
        verdict = json.loads(completed.stdout)
    except json.JSONDecodeError:
        verdict = None
    return verdict, completed.returncode, completed.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--pod-uid", help="appraise only signed observations for this workload identity")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    public_key = args.public_key_file.read_text().strip()
    verifier = args.verifier.resolve()
    policies = {}
    incomplete = False
    last_sequence = {}
    signed_count = 0
    stopped = set()
    with args.out.open("x", encoding="utf-8") as out, tempfile.TemporaryDirectory() as work:
        def emit(record):
            out.write(json.dumps(record) + "\n")
            out.flush()

        for index, event in read_journal(args.policy):
            if event["type"] == "COLLECTION_STOPPED":
                stopped.add("policy")
            if event["type"] in ("WATCH_GAP", "WATCH_ERROR"):
                emit({"event": "policy_journal_warning", "line": index, "observation": event})
                incomplete = True
            if event["type"] in ("SNAPSHOT", "ADDED", "MODIFIED", "DELETED"):
                obj = event["object"]
                policies[policy_key(obj)] = (index, obj)

        for index, event in read_journal(args.evidence):
            if event["type"] == "COLLECTION_STOPPED":
                stopped.add("evidence")
            if event["type"] in ("WATCH_GAP", "WATCH_ERROR"):
                emit({"event": "evidence_journal_warning", "line": index, "observation": event})
                incomplete = True
            if event["type"] not in ("SNAPSHOT", "ADDED", "MODIFIED", "DELETED"):
                continue
            obj = event["object"]
            record = receipt_fields(index, event)
            if not record["payload_digest"]:
                emit({**record, "status": "unsigned"})
                continue
            if args.pod_uid and record["pod_uid"] != args.pod_uid:
                emit({**record, "status": "outside_pod_scope"})
                continue
            signed_count += 1

            if record_chain(record, obj, last_sequence):
                incomplete = True

            key = evidence_policy_key(obj)
            if key not in policies:
                emit({**record, "status": "matching_policy_missing"})
                incomplete = True
                continue
            source_line, policy = policies[key]
            received = event["received_utc"]
            if not received.endswith("Z"):
                raise ValueError(f"line {index}: collector receipt must use UTC")
            # The existing verifier takes Unix seconds. Retain the full
            # timestamp separately even if it has nanosecond precision.
            receipt = datetime.datetime.fromisoformat(received[:19] + "+00:00")
            verdict, exit_code, stderr = verify(verifier, public_key, Path(work), obj, policy,
                                                int(receipt.timestamp()))
            if verdict is None:
                incomplete = True
            emit({**record, "status": "appraised" if verdict is not None else "verifier_error",
                  "matching_policy_line": source_line, "verifier_exit": exit_code, "verdict": verdict,
                  "verifier_stderr": stderr, "verification_mode": "replayed_at_recorded_receipt"})
        emit({"event": "journal_summary", "signed_observations": signed_count, "closed_journals": sorted(stopped)})
    if incomplete or not signed_count or stopped != {"evidence", "policy"}:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
