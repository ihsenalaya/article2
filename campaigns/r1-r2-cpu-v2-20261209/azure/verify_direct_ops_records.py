#!/usr/bin/env python3
"""Reconcile direct exec and TCP pilot outcomes with their archived effect records."""
import argparse
import json
from pathlib import Path

from bootstrap_pilot import CONTROL, WORKERS
from verify_direct_ops import EXEC, EXIT_CODES, PILOT_IP, PORTS


def replay(record):
    status = json.loads((record / "session.json").read_text())
    raw = record / "qualification"

    def output(label):
        row = json.loads((raw / f"{label}.json").read_text())
        if row["exit_code"] != 0:
            raise ValueError(f"{label} failed")
        return row["stdout"]

    nodes = json.loads(output("qualification-nodes"))["items"]
    versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
    expected = {CONTROL: "6.8.0-1074-azure", **dict.fromkeys(WORKERS, "6.8.0-1064-azure")}
    if versions != expected or not status["control_plane_boot_preserved"] or status["deallocation_exit"] != 0:
        raise ValueError("The kernel setup or deallocation verification differs")

    saved = status["direct_operations"]
    tetragon = "tetragon_overrides" in saved
    registration = json.loads((record / "nri-fixture-registration.json").read_text()) if tetragon else {}
    workers = {}
    expected_receipts = {kind: set() for kind in PORTS}
    for index, worker in enumerate(WORKERS, 1):
        name = f"direct-fixture-{index}"
        pod = json.loads(output(f"{name}-identity"))
        if pod["node"] != worker or pod["name"] != name:
            raise ValueError(f"Fixture placed on an unexpected node for {worker}")
        if tetragon:
            hooks = [json.loads(line) for line in registration[worker]["matched_lines"]]
            if not any(h["msg"] == "hook request to agent succeeded" and h["req-podUID"] == pod["uid"]
                       and h["req-podNamespace"] == pod["namespace"] and h["req-cgroups"] for h in hooks):
                raise ValueError(f"Tetragon NRI registration differs for {worker}")
        else:
            policy = json.loads(output(f"{name}-policy"))
            if (policy["spec"]["binding"]["podUID"] != pod["uid"]
                    or policy["spec"]["enforcementMode"] != "enforce"
                    or policy["status"]["verificationStatus"] != "Verified"
                    or policy["status"]["evidenceMode"] != "real"
                    or policy["status"]["appliedPolicyGeneration"] != policy["metadata"]["generation"]
                    or policy["status"]["appliedNodeName"] != worker
                    or not policy["status"]["appliedCgroupIDs"]):
                raise ValueError(f"The signed real-enforcement binding differs on {worker}")
        result = {"pod_uid": pod["uid"]}
        for phase in ("before", "after"):
            marker_prefix = f"{pod['namespace']}-{name}-{phase}"
            label = f"{name}-{phase}"
            rows = json.loads(output(f"{label}-attempts"))
            by_key = {(row["op"], row["condition"]): row for row in rows}
            if len(rows) != 4 or set(by_key) != {(op, kind) for op in ("exec", "network") for kind in PORTS}:
                raise ValueError(f"Expected four distinct attempts for {label}")
            checks = {}
            for kind, port in PORTS.items():
                start = phase == "before" or kind == "allow"
                execution, connection = by_key["exec", kind], by_key["network", kind]
                marker = output(f"{label}-marker-{kind}")
                if execution["target"] != EXEC[kind] or connection["target"] != f"{PILOT_IP}:{port}":
                    raise ValueError(f"Target differs for {label} {kind}")
                if connection["observation_id"] != f"{marker_prefix}-{kind}-1":
                    raise ValueError(f"Listener marker identity differs for {label} {kind}")
                if start:
                    expected_receipts[kind].add(connection["observation_id"])
                checks[kind] = {
                    "exec_expected_effect": (execution["execution_started"] == start and execution["success"] == start
                                             and execution["errno_is_eperm"] != start
                                             and execution.get("exit_code") == (EXIT_CODES[kind] if start else None)
                                             and marker == (f"started-{kind}\n" if start else "")),
                    "tcp_expected_return": (connection["success"] == start
                                            and connection["errno_is_eperm"] != start
                                            and not connection.get("observation_write_error")),
                }
            result[phase] = checks
        workers[worker] = result

    listeners = {}
    for kind, port in PORTS.items():
        output(f"listener-{kind}-live")
        rows = [json.loads(line) for line in output(f"listener-{kind}-final").splitlines()]
        accepted = sum(row["event"] == "accepted" for row in rows)
        markers = [row["observation_id"] for row in rows if row["event"] == "marker_received"]
        expected = expected_receipts[kind]
        verified = (rows[0]["event"] == "listening" and rows[0]["local"] == [PILOT_IP, port]
                    and accepted == len(markers) == len(expected) and set(markers) == expected)
        listeners[kind] = {"verified": verified, "accepted": accepted, "markers": markers,
                           "expected_markers": sorted(expected)}

    if workers != saved["workers"] or listeners != saved["listeners"]:
        raise ValueError("Replayed probe or listener outcomes differ from the session")
    result = {"formal": False, "versions": versions, "workers": workers, "listeners": listeners}
    verified = (all(all(all(check.values()) for check in worker[phase].values())
                    for worker in workers.values() for phase in ("before", "after"))
                and all(check["verified"] for check in listeners.values()))
    if tetragon:
        counters = {}
        exports = {}
        snapshots = json.loads((record / "fixture-lsm-export-snapshot.json").read_text())
        for worker in WORKERS:
            rows = json.loads(output(f"{worker}-direct-policy-after"))["policies"]
            policy = next(row for row in rows if row["name"] == "direct-exec-and-tcp")
            if policy["state"] != "TP_STATE_ENABLED" or policy["mode"] != "TP_MODE_ENFORCE":
                raise ValueError(f"Tetragon enforcement state differs on {worker}")
            counters[worker] = int(policy.get("stats", {}).get("action_counters", {}).get("override", 0))
            snapshot = snapshots[worker]
            counts = dict.fromkeys(("bprm_check_security", "socket_connect"), 0)
            for exported in snapshot["events"]:
                event = exported["process_lsm"]
                pod = event["process"]["pod"]
                if (pod["uid"] != workers[worker]["pod_uid"] or event["policy_name"] != policy["name"]
                        or event["action"] != "KPROBE_ACTION_OVERRIDE"):
                    raise ValueError(f"Exported policy or workload identity differs on {worker}")
                hook, argument = event["function_name"], event["args"][0]
                if hook == "bprm_check_security" and argument["linux_binprm_arg"]["path"] != EXEC["deny"]:
                    raise ValueError(f"Exported execution target differs on {worker}")
                if hook == "socket_connect" and argument["sockaddr_arg"] != {
                        "family": "AF_INET", "addr": PILOT_IP, "port": PORTS["deny"]}:
                    raise ValueError(f"Exported TCP target differs on {worker}")
                counts[hook] += 1
            if snapshot["exit_code"] or not all(counts.values()):
                raise ValueError(f"Missing bounded export evidence for one or both hooks on {worker}")
            exports[worker] = counts
        if counters != saved["tetragon_overrides"]:
            raise ValueError("Tetragon counters differ from the recorded summary")
        result["tetragon_overrides"] = counters
        result["nri_registration_verified"] = True
        result["bounded_tetragon_export_counts"] = exports
        verified = verified and all(count == 2 for count in counters.values())
    if verified != saved["verified"]:
        raise ValueError("Replayed verification differs from the session")
    result["verified"] = verified
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.record)
    with args.out.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
