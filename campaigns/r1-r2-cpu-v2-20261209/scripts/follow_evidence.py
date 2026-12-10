#!/usr/bin/env python3
"""Verify live receipts from the two existing watch journals on the pilot VM."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from appraise_evidence import evidence_policy_key, policy_key, receipt_fields, record_chain, verify

OBJECT_EVENTS = {"SNAPSHOT", "ADDED", "MODIFIED", "DELETED"}
WATCH_FAILURES = {"WATCH_GAP", "WATCH_ERROR"}
POLL_SECONDS = 0.1


def available_rows(stream):
    while True:
        start = stream.tell()
        line = stream.readline()
        if not line.endswith(b"\n"):
            stream.seek(start)
            return
        yield json.loads(line)


def follow(args, out, work):
    public_key = args.public_key_file.read_text().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", public_key):
        raise ValueError("An Ed25519 public key is required")
    verifier = args.verifier.resolve(strict=True)
    deadline = time.monotonic() + args.duration
    policies, last_sequence, pending = {}, {}, {}
    indices = {"policy": 0, "evidence": 0}
    closed = set()
    warnings = appraised = accepted = errors = 0

    def emit(row):
        out.write(json.dumps(row) + "\n")
        out.flush()

    with args.policy.open("rb") as policy, args.evidence.open("rb") as evidence:
        emit({"event": "live_verifier_started", "policy_namespace": args.policy_namespace,
              "poll_seconds": POLL_SECONDS, "monotonic_ns": time.monotonic_ns()})
        while time.monotonic() < deadline and closed != set(indices):
            for name, stream in (("policy", policy), ("evidence", evidence)):
                for event in available_rows(stream):
                    indices[name] += 1
                    index = indices[name]
                    kind = event["type"]
                    if kind == "COLLECTION_STOPPED":
                        closed.add(name)
                    if kind in WATCH_FAILURES:
                        warnings += 1
                        emit({"event": f"{name}_journal_warning", "line": index, "observation": event})
                    if kind not in OBJECT_EVENTS:
                        continue
                    obj = event["object"]
                    key = policy_key(obj) if name == "policy" else evidence_policy_key(obj)
                    if key[0] != args.policy_namespace:
                        continue
                    if name == "policy":
                        # The verifier binds to this exact generation and policy hash.
                        policies.setdefault(key, (index, event["received_utc"], obj))
                        continue
                    record = receipt_fields(index, event)
                    if not record["payload_digest"]:
                        emit({**record, "status": "unsigned"})
                        continue
                    if record_chain(record, obj, last_sequence):
                        warnings += 1
                    pending[index] = (key, record, obj)

            for index, (key, record, obj) in list(pending.items()):
                if key not in policies:
                    continue
                policy_index, policy_received_utc, matched = policies[key]
                started = time.monotonic_ns()
                now = time.time_ns()
                try:
                    verdict, exit_code, stderr = verify(verifier, public_key, work, obj, matched, now // 10**9)
                except subprocess.TimeoutExpired:
                    verdict, exit_code, stderr = None, None, "verifier timed out"
                del pending[index]
                if verdict is None:
                    errors += 1
                else:
                    appraised += 1
                    accepted += int(verdict["valid"])
                emit({**record, "status": "appraised" if verdict is not None else "verifier_error",
                      "matching_policy_line": policy_index, "matching_policy_received_utc": policy_received_utc,
                      "verification_mode": "live_on_pilot", "verification_started_unix_ns": now,
                      "verification_started_monotonic_ns": started, "verification_finished_monotonic_ns": time.monotonic_ns(),
                      "verifier_exit": exit_code, "verdict": verdict, "verifier_stderr": stderr})
            if closed != set(indices):
                time.sleep(POLL_SECONDS)

    for _, record, _ in pending.values():
        emit({**record, "status": "matching_policy_missing"})
    complete = closed == set(indices) and appraised > 0 and not (errors or warnings or pending)
    summary = {"event": "journal_summary", "complete": complete, "closed_journals": sorted(closed), "watch_rows": indices,
               "appraised": appraised, "accepted": accepted, "rejected": appraised - accepted,
               "verifier_errors": errors, "warnings": warnings, "missing_policy": len(pending)}
    emit(summary)
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--policy-namespace", required=True)
    parser.add_argument("--duration", type=int, required=True, help="maximum follow duration in seconds")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.duration <= 0:
        parser.error("--duration must be positive")
    with args.out.open("x", encoding="utf-8") as out, tempfile.TemporaryDirectory() as work:
        complete = follow(args, out, Path(work))
    if not complete:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
