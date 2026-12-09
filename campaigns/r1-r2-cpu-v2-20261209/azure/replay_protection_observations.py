#!/usr/bin/env python3
"""Check Tetragon event identities and summarize RuntimeGuard proof coverage."""
import argparse
import gzip
from collections import Counter
import json
from pathlib import Path


def rows(filename):
    if filename.suffix == ".gz":
        with gzip.open(filename, "rt") as stream:
            yield from map(json.loads, stream)
    else:
        with filename.open() as stream:
            yield from map(json.loads, stream)


def identities(directory):
    value = json.loads((directory / "reference-workload-identities.json").read_text())
    return {entry["uid"]: (container, entry) for container, entry in value.items()}


def tetragon(directory, events):
    observed = identities(directory)
    counts, matched, missing_ids, other, exported = (Counter() for _ in range(5))
    for row in rows(events):
        for event_type in ("process_lsm", "process_exec", "process_exit"):
            if event_type not in row:
                continue
            exported[event_type] += 1
            body = row[event_type]
            pod = body.get("process", {}).get("pod", {})
            uid = pod.get("uid")
            if uid is None:
                missing_ids[event_type] += 1
                continue
            if uid not in observed:
                other[event_type] += 1
                continue
            container, identity = observed[uid]
            if pod.get("name") != identity["name"] or container != pod.get("container", {}).get("id", "").removeprefix("containerd://"):
                missing_ids[event_type] += 1
                continue
            matched[identity["name"]] += 1
            label = body.get("function_name", event_type)
            action = body.get("action", "")
            counts[(label, action)] += 1
    return {"exported_records_by_type": dict(exported), "matched_records_per_pod": dict(matched),
            "identity_mismatches": dict(missing_ids), "other_uid_records_by_type": dict(other),
            "events": [{"hook_or_kind": hook, "action": action, "records": count}
                       for (hook, action), count in sorted(counts.items())]}


def runtimeguard(directory, appraisals):
    observed = identities(directory)
    receipt_archive = list(rows(directory / "transition-evidence-watch.jsonl"))
    policy_archive = list(rows(directory / "transition-policy-watch.jsonl"))
    result = {}
    for uid, (_, identity) in observed.items():
        name = identity["name"]
        journal = appraisals / f"{name}.jsonl"
        verdicts = rows(journal)
        count = Counter()
        sequences = set()
        conformances = Counter()
        reported_drops = set()
        reported_interval_drops = set()
        for row in verdicts:
            if row.get("pod_uid") != uid or row.get("status") == "unsigned":
                continue
            if row.get("status") != "appraised":
                count[row.get("status", "unclassified")] += 1
                continue
            evidence = receipt_archive[row["evidence_line"] - 1]["object"]
            policy = policy_archive[row["matching_policy_line"] - 1]["object"]
            status = evidence["status"]
            applied = set(map(int, policy["status"].get("appliedCgroupIDs", [])))
            if (identity["worker"] != evidence["spec"]["nodeName"]
                    or status["podUID"] != uid or int(status["cgroupID"]) != identity["cgroup_id"]
                    or identity["cgroup_id"] not in applied):
                count["cgroup_binding_unconfirmed"] += 1
            if row.get("sequence_or_chain_gap"):
                count["sequence_or_chain_gap"] += 1
            keyed = (row["monitor_epoch"], row["evidence_sequence"], row["payload_digest"])
            if keyed not in sequences and row["verdict"]["valid"]:
                conformances[row.get("conformance") or "unreported"] += 1
                for field, counters in (("drop_count", reported_drops),
                                        ("events_dropped_since_last_evidence", reported_interval_drops)):
                    if row.get(field) is not None:
                        counters.add(row[field])
            sequences.add(keyed)
            count["valid_at_receipt" if row["verdict"]["valid"] else "rejected_at_receipt"] += 1
        result[name] = {
            "pod_uid": uid, "distinct_signed_sequences": len(sequences), "observations": dict(count),
            "conformance_by_distinct_accepted_sequence": dict(conformances),
            "reported_cumulative_drop_counts_in_accepted_receipts": sorted(reported_drops),
            "reported_interval_drop_counts_in_accepted_receipts": sorted(reported_interval_drops),
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--appraisals", type=Path)
    args = parser.parse_args()
    qualification = args.record / "qualification"
    result = {"formal": False}
    comparator = qualification / "tetragon"
    events = comparator / "comparison-tetragon-events.jsonl.gz"
    if not events.is_file():
        events = comparator / "comparison-tetragon-events.jsonl"
    if events.is_file() and (comparator / "reference-workload-identities.json").is_file():
        result["tetragon"] = tetragon(comparator, events)
    if args.appraisals:
        result["runtimeguard"] = runtimeguard(qualification / "runtimeguard", args.appraisals)
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
