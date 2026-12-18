"""Offline consistency of the E10-N6 incident projection. Python 3.10+."""
import datetime as dt
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re

BASE = Path(__file__).resolve().parent


def need(test, message):
    if not test:
        raise ValueError(message)


def unique(items):
    obj = dict(items)
    need(len(obj) == len(items), "duplicate field")
    return obj


def pin(value):
    need(re.fullmatch(r"[a-f0-9]{64}", value) and value != "0" * 64, "digest")


def verify(doc):
    need(doc["schema"] == "RuntimeGuard/E10/network/incident/v1" and
         doc["session"] == "E10-N6" and doc["status"] == "closed_before_pilot", "incident")
    need(doc["target"] == dict(excluded_pilot=1, formal=10, receiver="same-node-pod"), "target")
    need(doc["counts"] == dict(slot_reservations=0, pilot_verified=0, formal_attempted=0,
                              formal_verified=0, exported_trials=0, missing=10), "coverage")
    need(doc["evidence"] == dict(network_effect=None, decision_at_lot_four=None,
                                report_signatures=None, fresh_gpu_attestation=None,
                                physical_assignment=None), "no observations")
    need(doc["activation"] == dict(manager_rollout_reported=True, agent_rollout_reported=True,
                                  driver_exit=1, assertion_messages=9, enforce_confirmed=None,
                                  root_cause=None, operational_success=False), "activation")
    state = "PowerState/deallocated"
    need(doc["closure"] == dict(manager_restored=True, agent_restored=None,
                               full_restoration_confirmed=False, command_state=state,
                               instance_view=state, supervisor_state=state), "closure")
    timing = doc["timing_utc"]
    labels = ("reserved start_requested running activation_failed manager_restored closing "
              "off instance_view supervision guard cap").split()
    need(set(timing) == set(labels), "event coverage")
    times = [dt.datetime.strptime(timing[k], "%Y-%m-%dT%H:%M:%SZ") for k in labels]
    need(times == sorted(times) and timing["reserved"] == "2026-12-18T22:33:49Z", "UTC order")
    c = doc["compute"]
    need(c["maximum_seconds"] == (times[-1] - times[0]).total_seconds() == 5400 and
         (times[-1] - times[-2]).total_seconds() >= c["shutdown_reserve_seconds"] == 900,
         "time cap or exit reserve")
    elapsed = c["reservation_seconds"]
    need(elapsed == Decimal("255.31") and
         abs((times[6] - times[0]).total_seconds() - float(elapsed)) < 1, "reservation interval")
    rate = c["hourly_usd"]
    need(rate == Decimal("6.98") and
         (elapsed * rate / 3600).quantize(Decimal("0.0001")) == c["estimated_usd"]
         <= c["maximum_usd"] == rate * 5400 / 3600 == Decimal("10.47"), "compute estimate")
    regs = doc["follow_up"]
    need(regs["kind"] == "offline_only" and regs["passed_as_reported"] == regs["case_count"] == 15,
         "follow-up scope")
    records = doc["restricted_sha256"]
    need(set(records) == set(("lease events activation_stdout activation_stderr "
                              "operator_rollback driver_rc instance_view off supervisor").split()), "inventory")
    for value in [*records.values(), doc["source_pin_sha256"], regs["readiness_sha256"], regs["tests_sha256"]]:
        pin(value)


if __name__ == "__main__":
    remaining = {"acquisition.json", "README.md", "verify.py"}
    for line in (BASE / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        expected, name = line.split("  ")
        need(name in remaining, "unexpected file")
        remaining.remove(name)
        path = BASE / name
        need(path.is_file() and not path.is_symlink() and
             hashlib.sha256(path.read_bytes()).hexdigest() == expected, "file digest")
    need(not remaining, "missing file")
    verify(json.loads((BASE / "acquisition.json").read_bytes(),
                      object_pairs_hook=unique, parse_float=Decimal))
    print("E10-N6 incident consistent. No pilot, 0/10 attempted. Deallocation recorded.")
    print("Manager restored. Agent restoration and enforcement unconfirmed.")
