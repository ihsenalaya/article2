"""Verify the redacted N2 incident. No infrastructure access."""
from pathlib import Path
from datetime import datetime
import hashlib
import json
import re
import sys


def need(test):
    if not test:
        raise ValueError("inconsistent N2 disclosure")


def pin(value):
    need(type(value) is str and re.fullmatch("[a-f0-9]{64}", value))


def audit(root):
    entries = ["README.md", "acquisition.json", "verify.py"]
    hashes = [hashlib.sha256((root / k).read_bytes()).hexdigest() + "  " + k for k in entries]
    need((root / "SHA256SUMS").read_text().splitlines() == hashes)
    d = json.loads((root / "acquisition.json").read_bytes())
    need(d["schema"] == "rg-e10-n2/disclosure/1" and d["reservation"] == "N2")
    need(d["target"] == 10 and d["closed"] is True and d["complete"] is False)
    plan = ["N1-Q-violation-01"] + ["D1-F-violation-%02d" % j for j in range(1, 11)]
    need(d["slots_proposed"] == plan)
    pilot, = d["records"]
    need(pilot["pilot"] is True and pilot["slot"] == plan[0] and pilot["state"] == "held")
    pin(pilot["reservation_record"])
    pin(pilot["incident_record"])
    need(d["counts"] == dict(formal_reserved=0, formal_exported=0, pilot_exported=0,
                            attributed_EPERM=0, receiver_effect=0, expected_chain=0, granted=0))
    need({"frozen", "controller", "pilot_ciphertext", "supervisor", "events", "stop",
          "cleanup", "watch", "restore", "witness_manifest", "incident_manifest",
          "receiver", "observer_binary", "embedded_bpf", "plan", "design"} <= set(d["sha256"]))
    for v in d["sha256"].values():
        pin(v)
    for name, count in (("incident", 4), ("witness", 3)):
        archives = d["archive_ciphertexts"][name]
        need(len(archives) == count)
        for v in archives.values():
            pin(v)
    need(len(d["excluded_controls"]) == 2)
    for i, c in enumerate(d["excluded_controls"]):
        need(c["arm"] == ("grant", "withhold")[i] and c["errno"] == i)
        need(c["valid"] is True and c["authorized_and_compliant"] is (i == 0))
        pin(c["status"])
        need(len(c["tables"]) == 2)
        for j, t in enumerate(c["tables"]):
            pin(t["sha256"])
            need(t["index"] == j and t["table_rows"] == dict(
                exec_rules=0, file_rules=0, net_rules=0, cgroup_configs=0))
    obs = d["pilot_observations"]
    need(obs["network_effect"] is None and obs["key_decision"] is None)
    need(obs["batches_documented"] == 0 and obs["preflight_clock_width_ns"] == [440606, 486006])
    t = d["timeline"]
    need(t["watch_timeout"][0] == t["stop_requested"] and len(t["watch_timeout"]) == 2)
    need(d["expired_view_requests"] == 2)
    order = ["network-start", "begin-model", "scheduled", "held", "D-P",
             "verified-before-exec", "protected-launch", "loading", "closing", "off"]
    need(all(len(t[k]) == (4 if k == "loading" else 1) for k in order))
    times = [datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
             for s in [t["stop_requested"]] + [s for k in order for s in t[k]]]
    need(times == sorted(times) and (times[1] - times[0]).total_seconds() == 14)
    s = d["shutdown"]
    need(t["stop_requested"] < s["cpu"] < t["protected-launch"][0])
    need(t["closing"][0] < s["gpu"] <= t["off"][0] < s["cpu_removed"])
    need(d["resource_checks"] == dict(cpu_deallocated=True, gpu_deallocated=True,
                                     temporary_resources_removed=True))
    need(d["recovery"] == dict(restore_rc=1, manager_restoration_confirmed=False,
                              post_restore_links_confirmed=False))
    return dict(controls=2, pilots_interrupted=1, formal_reserved=0, formal_completed=0,
                formal_target=10, complete=False, restoration_confirmed=False)


if __name__ == "__main__":
    print(json.dumps(audit(Path(__file__).resolve().parent), sort_keys=True))
