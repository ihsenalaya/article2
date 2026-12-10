#!/usr/bin/env python3
"""Check Tetragon event identities and summarize RuntimeGuard proof coverage."""
import argparse
import gzip
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path


def lines(filename):
    source = gzip.open(filename, "rb") if filename.suffix == ".gz" else filename.open("rb")
    with source:
        yield from source


def rows(filename):
    yield from map(json.loads, lines(filename))


def identities(directory):
    value = json.loads((directory / "reference-workload-identities.json").read_text())
    return {entry["uid"]: (container, entry) for container, entry in value.items()}


def tetragon(directory, events, *, export_multiplicity=False):
    observed = identities(directory)
    counts, matched, missing_ids, other, exported = (Counter() for _ in range(5))
    fixture_counts = Counter()
    fixture_hashes = defaultdict(set)
    other_file_paths = Counter()
    for line in lines(events):
        row = json.loads(line)
        for event_type in ("process_lsm", "process_exec", "process_exit"):
            if event_type not in row:
                continue
            exported[event_type] += 1
            body = row[event_type]
            pod = body.get("process", {}).get("pod", {})
            uid = pod.get("uid")
            if export_multiplicity and body.get("function_name") == "file_open":
                path_types = [arg.get("file_arg", {}).get("path", "") for arg in body.get("args", [])]
                scope = "workload" if uid in observed else pod.get("name", "unknown")
                if any(path.startswith("/validation/") and path.endswith("/expected.txt") for path in path_types):
                    fixture_counts[scope] += 1
                    fixture_hashes[scope].add(hashlib.sha256(line).digest())
                else:
                    other_file_paths[scope] += 1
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
    result = {"exported_records_by_type": dict(exported), "matched_records_per_pod": dict(matched),
              "identity_mismatches": dict(missing_ids), "other_uid_records_by_type": dict(other),
              "events": [{"hook_or_kind": hook, "action": action, "records": count}
                         for (hook, action), count in sorted(counts.items())]}
    if export_multiplicity:
        result["file_fixture_export"] = {
            label: {"raw_records": count, "distinct_raw_lines": len(fixture_hashes[label])}
            for label, count in sorted(fixture_counts.items())
        }
        result["other_file_path_records"] = dict(other_file_paths)
    return result


def utc_order(stamp):
    second, _, fraction = stamp.removesuffix("Z").partition(".")
    return second, fraction.ljust(9, "0")


def runtimeguard(directory, appraisals, watches=None):
    observed = identities(directory)
    watch_directory = watches or directory
    receipt_archive = list(rows(watch_directory / "transition-evidence-watch.jsonl"))
    policy_history = defaultdict(list)
    for event in rows(watch_directory / "transition-policy-watch.jsonl"):
        if event["type"] not in ("SNAPSHOT", "ADDED", "MODIFIED", "DELETED"):
            continue
        policy = event["object"]
        meta = policy["metadata"]
        key = (meta["namespace"], meta["name"], meta["generation"],
               policy["spec"].get("derivation", {}).get("policyHash"))
        policy_history[key].append((utc_order(event["received_utc"]), event["type"], policy))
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
            status = evidence["status"]
            ref = evidence["spec"]["policyRef"]
            key = ref["namespace"], ref["name"], status["policyGeneration"], status["policyHash"]
            earlier = [event for event in policy_history[key] if event[0] <= utc_order(row["received_utc"])]
            policy = earlier[-1][2] if earlier and earlier[-1][1] != "DELETED" else {}
            policy_status = policy.get("status", {})
            applied = set(map(int, policy_status.get("appliedCgroupIDs", [])))
            proof_cgroup = int(status["cgroupID"])
            if (identity["worker"] != evidence["spec"]["nodeName"] or status["podUID"] != uid
                    or policy.get("spec", {}).get("binding", {}).get("podUID") != uid
                    or policy_status.get("appliedNodeName") != identity["worker"]
                    or policy_status.get("appliedPolicyGeneration") != status["policyGeneration"]
                    or proof_cgroup not in applied):
                count["cgroup_binding_unconfirmed"] += 1
            elif proof_cgroup == identity["cgroup_id"]:
                count["exact_workload_cgroup_at_receipt"] += 1
            else:
                count["other_applied_cgroup_at_receipt"] += 1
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
    parser.add_argument("--runtimeguard-watches", type=Path, help="directory of independently recovered full watch journals")
    parser.add_argument("--export-multiplicity", action="store_true", help="count distinct raw file fixture export lines")
    args = parser.parse_args()
    qualification = args.record / "qualification"
    result = {"formal": False}
    comparator = qualification / "tetragon"
    events = comparator / "comparison-tetragon-events.jsonl.gz"
    if not events.is_file():
        events = comparator / "comparison-tetragon-events.jsonl"
    if events.is_file() and (comparator / "reference-workload-identities.json").is_file():
        result["tetragon"] = tetragon(comparator, events, export_multiplicity=args.export_multiplicity)
    if args.appraisals:
        result["runtimeguard"] = runtimeguard(qualification / "runtimeguard", args.appraisals, args.runtimeguard_watches)
    with args.out.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
