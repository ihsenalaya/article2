"""Independent, offline accounting of the published D2D device-open observations.

Checks the public projection and its byte commitments. The underlying reports,
private signatures, raw maps, executable and power-state receipts cannot be
verified anew from these two files. No inference or key release is established.
"""
from collections import Counter
from datetime import datetime
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

# The inventory cites the device roster. Closure cites the enclosing session.
ROSTER = "1af08bbf25e621e39747e4e3867ff3f81ae26d5979cb3c837bccef6375b436f3"
SESSION = "db3fb76f4055b4179ec24ccb7eebbc1fff0c192ff33a23068b2765958ae37f27"
RESTORED = "91f7044c88760ecc1977bec666eee9d3ed5d399df15cbea9b1b7038ab5996cc2"
CLOSURE = "f8b2aeedbbd333f38651e19ecf09d0b9edf45f661d00d1a2a29765e150d92b55"


def require(condition, message):
    if not condition:
        raise ValueError("D2D: " + message)


def unique(items):
    obj = dict(items)
    require(len(items) == len(obj), "repeated JSON field")
    return obj


def invalid(_):
    raise ValueError("D2D: non-finite value")


def read(path):
    require(path.is_file() and not path.is_symlink(), "missing regular file")
    raw = path.read_bytes()
    obj = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid, parse_float=Decimal)
    require(type(obj) is dict, "expected object")
    return obj, hashlib.sha256(raw).hexdigest()


def check_fields(obj, expected, label):
    for key, value in expected.items():
        require(type(obj.get(key)) is type(value) and obj[key] == value, label + " " + key)


def hashes(obj, stems, seen):
    for stem in stems.split():
        value = obj[stem + "_sha256"]
        require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
                and value != "0"*64 and value not in seen, "invalid or reused " + stem)
        seen.add(value)


def audit(g, summary, digest):
    check_fields(g, dict(series="E10-device-20261218-D2D", schema="E10-D2D-offline-inventory/v1",
                         schedule_sha256=ROSTER, held=[], not_started=[],
                         openings_complete=True), "inventory")
    check_fields(summary, dict(series="D2D", reservation="D12", schedule_sha256=SESSION,
                               inventory_sha256=digest, prior_D2C_included=0, held=[]), "accounting")
    seen = set()
    hashes(g["cohort"], "agent_and_tables boot gpu image", seen)
    hashes(summary, "check frozen inventory receipt_idx schedule", seen)
    hashes(g, "schedule", seen)
    controls, rows = g["controls_excluded"], g["observations"]
    require(type(controls) is list and type(rows) is list and len(controls) == 2 and
            len(rows) == 20, "expected two controls and twenty formal observations")
    arms = Counter()
    leaves = set()
    previous = matched = opened = denied = reports = control_reports = 0
    for i, row in enumerate(controls + rows):
        control = i < 2
        grant = i % 2 == 0
        arm = "grant" if grant else "withhold"
        if control:
            name = "D2D-control-" + arm
            require(not {"receipt_sha256", "arm", "pair"}.intersection(row), "control reused")
        else:
            pair = i // 2
            name = "D2D-F-gpu_" + ("allow" if grant else "deny") + f"-{pair:02d}"
            check_fields(row, dict(arm=arm, pair=pair), name)
            hashes(row, "receipt", seen)
            arms[arm] += 1
        check_fields(row, dict(slot=name, mode=1, pre_valid=True, post_valid=True,
                              pre_conformance="conform", pre_authorized_and_compliant=True,
                              terminal="revoked", tables_empty_00=True, tables_empty_01=True), name)
        hashes(row, "pod_uid observations decision policy configuration pre_report "
                    "post_report terminal_report", seen)
        for key in ("application_cgroup", "pid", "tid", "generation", "begin_ns", "event_ns",
                    "end_ns", "pre_sequence", "post_sequence", "reports_verified"):
            require(type(row[key]) is int and row[key] > 0, name + " " + key)
        leaf = row["application_cgroup"]
        require(leaf not in leaves, "reused leaf")
        leaves.add(leaf)
        require(row["pid"] == row["tid"] and
                previous < row["begin_ns"] <= row["event_ns"] <= row["end_ns"], name + " event")
        previous = row["end_ns"]
        require(row["pre_sequence"] < row["post_sequence"] < row["reports_verified"],
                name + " report order")
        for key in ("errno", "decision"):
            require(type(row[key]) is int and row[key] in (0, 1), name + " " + key)
        compliant = row["post_authorized_and_compliant"]
        status = row["post_conformance"]
        require(type(compliant) is bool and status in ("conform", "violation"), name + " report")
        success = row["errno"] == 0
        kernel = not success and row["decision"] == 1
        attributed = kernel and not compliant and status == "violation"
        effect = (success and row["decision"] == 0 and compliant and status == "conform"
                  if grant else attributed)
        check_fields(row, dict(opened=success, effect="opened" if success else "EPERM",
                               kernel_eperm_and_denial=kernel, attributed_eperm_in_view=attributed,
                               expected_effect_and_report=effect), name)
        if control:
            require(effect, "qualification failed")
            control_reports += row["reports_verified"]
        else:
            # Account for complete adverse observations without dropping them.
            reports += row["reports_verified"]
            matched += effect
            opened += grant and success
            denied += (not grant) and attributed
    require(arms == {"grant": 10, "withhold": 10} and len(leaves) == 22, "cohort")
    check_fields(g, dict(planned=20, reserved=len(rows), verified=len(rows),
                         expected_effect_and_report=matched, arm_counts=dict(arms)), "inventory")
    totals = dict(verified=len(rows), planned=20, controls_excluded=len(controls),
                  grant_opened=opened, withhold_attributed_eperm=denied, matched=matched,
                  verified_reports=reports, missing=20-len(rows), held=g["held"])
    check_fields(summary, totals, "totals")
    end = summary["closed"]
    hashes(end, "lease ledger manager_record manager_runtime manager view", seen)
    check_fields(end, dict(controller_exit=0, incident=False, reported="PowerState/deallocated",
                           manager_sha256=RESTORED), "closure")
    datetime.strptime(end["utc"], "%Y-%m-%dT%H:%M:%SZ")
    seconds, cost = end["elapsed_s"], end["estimated_compute_usd"]
    require(type(seconds) in (int, Decimal) and 0 < seconds <= 3600 and
            type(cost) in (int, Decimal) and 0 < cost <= Decimal("6.98") and
            abs(seconds * Decimal("6.98") / 3600 - cost) <= Decimal("0.00006"), "time or cost")
    return dict(totals, reported=end["reported"], control_reports_excluded=control_reports,
                arm_counts=dict(arms))


def run(root: Path):
    """Return the public counts for this immutable release or raise ValueError."""
    try:
        g, digest = read(root / "gpu.json")
        summary, closure_hash = read(root / "gpu-closure.json")
        totals = audit(g, summary, digest)
        # Pin the complete accounting file, which in turn commits the inventory.
        require(closure_hash == CLOSURE, "different closure bytes")
        return totals
    except (KeyError, TypeError, OSError, AttributeError) as exc:
        raise ValueError("D2D: missing or malformed evidence") from exc


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(run(parser.parse_args().root), sort_keys=True))
