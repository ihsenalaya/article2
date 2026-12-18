"""Public consistency checks for the interrupted N3 window."""
import hashlib
import json
from pathlib import Path
import re


def need(ok):
    if not ok:
        raise ValueError("N3 inventory mismatch")


def audit(folder):
    expected = [hashlib.sha256((folder / f).read_bytes()).hexdigest() + "  " + f
                for f in ("README.md", "acquisition.json", "verify.py")]
    need((folder / "SHA256SUMS").read_text().splitlines() == expected)
    d = json.loads((folder / "acquisition.json").read_bytes())
    need(d["reservation"] == "N3" and d["closed"] is True and d["complete"] is False)
    need(d["target"] == 10 and d["records"] == [] and d["excluded_controls"] == [])
    need(d["slots_proposed"] == ["N3-Q-violation-01"] +
         ["D1-F-violation-%02d" % i for i in range(1, 11)])
    need(d["counts"] == dict(formal_reserved=0, formal_exported=0, pilot_exported=0,
                             attributed_EPERM=0, receiver_effect=0, expected_chain=0, granted=0))
    need(d["recovery"] == dict(n2_confirmed=False, manager_restoration_confirmed=False,
                               post_restore_links_confirmed=False))
    need(d["resource_checks"] == dict(cpu_deallocated=True, gpu_deallocated=True,
                                      temporary_resources_removed=True))
    need(d["stop"] == dict(stage="retirement", reason="policy ownership",
                           initial_matches=2, withdrawals_issued=0))
    need(len(d["private_archives"]) == 4)
    need({"n2-recovery-audit.jsonl", "n2-recovery-restore.jsonl", "frozen", "controller",
          "recovery_guest", "cleanup", "private_export", "log"} <= set(d["sha256"]))
    for h in list(d["sha256"].values()) + list(d["private_archives"].values()):
        need(re.fullmatch("[0-9a-f]{64}", h))
    events = d["timeline"]
    need([e["event"] for e in events] == ["reserved", "start-request", "power", "power",
         "tunnel", "n2-recovery-start", "closing", "off"])
    times = [e["at"] for e in events]
    need(times == sorted(times))
    s = d["shutdown"]
    need(times[-2] <= s["cpu"] < s["gpu"] < s["cpu_removed"])
    print("N3 consistency OK. No pilot, 0/10 formal, no verified network outcome.")


if __name__ == "__main__":
    audit(Path(__file__).resolve().parent)
