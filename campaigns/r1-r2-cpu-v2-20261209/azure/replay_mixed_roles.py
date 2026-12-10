#!/usr/bin/env python3
"""Reconstruct direct mixed-role coverage from Pod and listener observations."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from bootstrap_pilot import WORKERS
from qualify_mixed_roles import CONTENT, FILES, ROLES
from replay_tetragon_fixture_attribution import epoch_ns
from verify_direct_ops import EXEC, EXIT_CODES, PILOT_IP, PORTS


def command(directory, name):
    result = json.loads((directory / f"{name}.json").read_text())
    if result["exit_code"]:
        raise ValueError(f"{name}: expected a completed observation command")
    return result["stdout"]


def observed_rows(directory, fixtures):
    addresses = {"exec": EXEC, "file": FILES, "network": {kind: f"{PILOT_IP}:{port}" for kind, port in PORTS.items()}}
    markers = {kind: set() for kind in PORTS}
    overlap = {}
    overlap_ns = {}
    results = []
    for phase in ("before", "after"):
        timing = defaultdict(list)
        for fixture in fixtures:
            name, role = fixture["name"], fixture["role"]
            prefix = f"{name}-{phase}"
            probe = json.loads(command(directory, f"{prefix}-attempts"))
            expected_keys = {(key, expected) for key in addresses for expected in ("allow", "deny")}
            if len(probe) != 6 or {(row["op"], row["condition"]) for row in probe} != expected_keys:
                raise ValueError(f"{prefix}: incomplete or duplicate attempts")
            timing[fixture["worker"]].append((epoch_ns(probe[0]["started_utc"]), epoch_ns(probe[-1]["finished_utc"])))
            for row in probe:
                op = row["op"]
                permit = phase == "before" or row["condition"] == "allow"
                kind = ROLES[role][int(row["condition"] == "deny")]
                matched = (row["target"] == addresses[op][kind] and row["rep"] == 1 and
                           row["success"] == permit and row["errno_is_eperm"] != permit)
                if op == "exec":
                    observed = command(directory, f"{prefix}-exec-{kind}")
                    expected = f"started-{kind}\n" if permit else ""
                    matched = (matched and observed == expected and row["execution_started"] == permit and
                               row.get("exit_code") == (EXIT_CODES[kind] if permit else None))
                elif op == "file":
                    observed = command(directory, f"{prefix}-file-{kind}")
                    exit_code = int(command(directory, f"{prefix}-read-exit-{kind}"))
                    error = command(directory, f"{prefix}-read-stderr-{kind}")
                    matched = (matched and observed == (CONTENT[kind] if permit else "")
                               and (exit_code == 0) == permit
                               and (not error if permit else FILES[kind] in error and "Operation not permitted" in error))
                else:
                    ref = row["observation_id"]
                    matched = matched and ref.endswith(f"-{prefix}-{row['condition']}-1") and not row.get("observation_write_error")
                    if permit:
                        markers[kind].add(ref)
                results.append({"phase": phase, "worker": fixture["worker"], "pod_uid": fixture["uid"],
                                "role": role, "op": op, "expected_permit": permit, "matched": matched, "probe": row})
        overlap_ns[phase] = {node: max(0, min(end for _, end in windows) - max(start for start, _ in windows))
                             for node, windows in timing.items() if len(windows) == 2}
        overlap[phase] = {node: overlap_ns[phase].get(node, 0) > 0 for node in WORKERS}
    return results, overlap, overlap_ns, markers


def replay(directory):
    fixtures = json.loads((directory / "mixed-role-workloads.json").read_text())
    if (len(fixtures) != 4 or len({fixture["uid"] for fixture in fixtures}) != 4
            or {(row["worker"], row["role"]) for row in fixtures} != {(node, role) for node in WORKERS for role in ROLES}):
        raise ValueError("Two distinct fixture roles per worker are required")
    rows, overlap, overlap_ns, expected = observed_rows(directory, fixtures)
    listeners = {}
    for kind, port in PORTS.items():
        command(directory, f"listener-{kind}-live")
        observed = [json.loads(line) for line in command(directory, f"listener-{kind}-final").splitlines()]
        received = [row["observation_id"] for row in observed if row["event"] == "marker_received"]
        accepts = sum(row["event"] == "accepted" for row in observed)
        matched = (observed[0]["local"] == [PILOT_IP, port] and Counter(received) == Counter(expected[kind])
                   and accepts == len(expected[kind]))
        listeners[kind] = {"accepted": accepts, "matched": matched}
    return {"formal": False, "verified": all(row["matched"] for row in rows) and
            all(all(phase.values()) for phase in overlap.values()) and all(row["matched"] for row in listeners.values()),
            "phase_overlap": overlap, "phase_overlap_ns": overlap_ns, "listeners": listeners, "attempts": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.record)
    with args.out.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
