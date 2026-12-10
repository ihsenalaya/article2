#!/usr/bin/env python3
"""Check every scoped receipt and align verifier activity to the pilot clock."""
import argparse
from collections import Counter
import datetime
import json
from pathlib import Path
import statistics
import tempfile

from appraise_evidence import evidence_policy_key, policy_key, read_journal, receipt_fields, verify
from follow_evidence import OBJECT_EVENTS


def utc_ns(stamp):
    if not stamp.endswith("Z"):
        raise ValueError(f"Expected a UTC receipt timestamp: {stamp}")
    second, _, fraction = stamp[:-1].partition(".")
    epoch_seconds = int(datetime.datetime.fromisoformat(second + "+00:00").timestamp())
    return epoch_seconds * 10**9 + int(fraction.ljust(9, "0"))


def replay(directory, verifier, public_key, work):
    plan = json.loads((directory / "resource-clock-plan.json").read_text())
    resources = json.loads((directory / "node-resources.json").read_text())
    if resources["run_id"] != plan["run_id"]:
        raise ValueError("The resource summary belongs to a different workload")
    pilot = resources["nodes"]["pilot"]
    name, = (name for name in pilot["components"] if name.startswith("runtimeguard-rg-proof-")
             and name.endswith("-verifier"))
    component = pilot["components"][name]
    low, high = plan["nodes"]["pilot"]["monotonic_offset_interval_ns"]
    begin = plan["measurement_begin_reference_ns"] + high
    end = plan["measurement_end_reference_ns"] + low
    policies = dict(read_journal(directory / "transition-policy-watch.jsonl"))
    receipts = dict(read_journal(directory / "transition-evidence-watch.jsonl"))
    expected = {index: receipt_fields(index, row) for index, row in receipts.items()
                if row["type"] in OBJECT_EVENTS and evidence_policy_key(row["object"])[0] == plan["run_id"]
                and row["object"].get("status", {}).get("signature", {}).get("payloadDigest")}
    work_uids = {row["uid"] for row in json.loads((directory / "reference-workload-identities.json").read_text()).values()}
    inside = Counter()
    inside_pods = Counter()
    pending = set(expected)
    durations, start_delays = [], []
    accepted = 0
    report = None
    for _, row in read_journal(directory / "transition-verifier.jsonl"):
        if row["event"] == "journal_summary":
            report = row
        if row.get("status") != "appraised":
            continue
        index = row["evidence_line"]
        if index not in pending or any(row[key] != value for key, value in expected[index].items()):
            raise ValueError(f"Verifier row does not match scoped receipt {index}")
        pending.remove(index)
        evidence = receipts[index]["object"]
        policy = policies[row["matching_policy_line"]]
        if (row["pod_uid"] not in work_uids or evidence_policy_key(evidence) != policy_key(policy["object"])
                or row["matching_policy_received_utc"] != policy["received_utc"]):
            raise ValueError(f"Incorrect policy or Pod binding for receipt {index}")
        verdict, status, _ = verify(verifier, public_key, work, evidence, policy["object"],
                                    row["verification_started_unix_ns"] // 10**9)
        if verdict != row["verdict"] or status != row["verifier_exit"]:
            raise ValueError(f"Cryptographic replay differs for receipt {index}")
        accepted += int(verdict["valid"])
        started = row["verification_started_monotonic_ns"]
        finished = row["verification_finished_monotonic_ns"]
        if finished < started:
            raise ValueError(f"Reversed verification interval for receipt {index}")
        if begin <= started <= finished < end:
            inside["accepted" if verdict["valid"] else "rejected"] += 1
            inside_pods[row["pod_uid"]] += 1
            durations.append(finished - started)
            start_delays.append(row["verification_started_unix_ns"] - utc_ns(row["received_utc"]))
    if (pending or not report or not report["complete"] or report["appraised"] != len(expected)
            or report["accepted"] != accepted or report["watch_rows"] != {"evidence": len(receipts), "policy": len(policies)}):
        raise ValueError("The live verifier did not account for every scoped signed receipt and both sealed watches")
    return {
        "run_id": plan["run_id"], "scope": "descriptive qualification of the metered pilot verifier",
        "verifier_service": name, "measured_component": component,
        "all_observations": {"appraised": len(expected), "accepted": accepted, "rejected": len(expected) - accepted},
        "fully_inside_measured_window": {"appraised": len(durations), "accepted": inside["accepted"],
                                         "rejected": inside["rejected"], "observed_pod_uids": len(inside_pods),
                                         "appraisals_by_pod_uid": dict(sorted(inside_pods.items()))},
        "window_alignment": {"pilot_offset_interval_ns": [low, high], "conservative_pilot_begin_ns": begin,
                             "conservative_pilot_end_ns": end},
        "inside_window_verification_duration_ns": {"median": statistics.median(durations) if durations else None,
                                                    "max": max(durations) if durations else None},
        "inside_window_receipt_to_verification_start_ns": {"min": min(start_delays) if start_delays else None,
                                                          "max": max(start_delays) if start_delays else None,
                                                          "median": statistics.median(start_delays) if start_delays else None},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualification", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--public-key-file", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        summary = replay(args.qualification, args.verifier.resolve(strict=True),
                         args.public_key_file.read_text().strip(), Path(work))
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(summary, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
