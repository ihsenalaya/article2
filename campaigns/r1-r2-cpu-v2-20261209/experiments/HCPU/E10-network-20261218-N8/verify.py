"""Offline consistency of the E10-N8 incident projection. Python 3.10+."""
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


def utc(text):
    need(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z", text), "UTC")
    whole, _, frac = text[:-1].partition(".")
    stamp = dt.datetime.fromisoformat(whole).replace(tzinfo=dt.timezone.utc)
    return Decimal(int(stamp.timestamp())) + Decimal("0." + (frac or "0"))


def verify(doc):
    need(doc["schema"] == "RuntimeGuard/E10/network/incident/v1" and
         doc["session"] == "E10-N8" and doc["status"] == "closed_before_pilot", "incident")
    need(doc["target"] == dict(excluded_pilot=1, formal=10, receiver="same-node-pod"), "target")
    need(doc["counts"] == dict(slot_reservations=0, pilot_attempted=0, pilot_verified=0,
                              formal_attempted=0, formal_verified=0, exported_trials=0, missing=10), "coverage")
    need(doc["evidence"] == dict(model_launched=False, network_effect=None, decision_at_lot_four=None,
                                report_signatures=None, fresh_gpu_attestation=None,
                                physical_assignment=None), "no trial evidence")
    steps = dict.fromkeys("opened identify cache grant withhold switch restore closed".split(), 0)
    need(doc["activation"] == dict(steps=steps, driver_exit=1, operational_success=False), "activation")
    state = "PowerState/deallocated"
    need(doc["closure"] == dict(manager_restored=True, agent_restored=True,
                               full_restoration_confirmed=True, command_state=state,
                               instance_view=state, supervisor_state=state), "closure")
    timing = doc["timing_utc"]
    labels = ("reserved start_requested running deployed runtime_protected receiver_ready manager_restored "
              "agent_restored closing off instance_view supervision guard cap").split()
    need(set(timing) == set(labels), "event coverage")
    times = [utc(timing[k]) for k in labels]
    need(times == sorted(times) and timing["reserved"] == "2026-12-18T23:14:39Z", "UTC order")
    c = doc["compute"]
    need(c["maximum_seconds"] == times[-1] - times[0] == 5100 and
         times[-1] - times[-2] >= c["shutdown_reserve_seconds"] == 900,
         "time cap or exit reserve")
    elapsed = c["reservation_seconds"]
    need(elapsed == Decimal("690.38") and abs(times[9] - times[0] - elapsed) < 1, "reservation interval")
    rate = c["hourly_usd"]
    need(rate == Decimal("6.98") and
         abs(elapsed * rate / 3600 - c["estimated_usd"]) <= Decimal("0.00006") and
         c["estimated_usd"] <= c["maximum_usd"] == Decimal("9.89") and
         rate * 5100 / 3600 <= c["maximum_usd"], "compute")
    grant, withhold = doc["device_controls_excluded"]
    need(times[3] < utc(grant["at"]) < utc(withhold["at"]) < times[4], "control order")
    for record, arm, value in [(grant, "grant", 0), (withhold, "withhold", 1)]:
        need(record["arm"] == arm and record["matched"] is True and record["mode"] == 1 and
             record["decision"] == value == record["errno"], "excluded control")
    gate = doc["guard"]
    need(gate["stage"] == "Series.setup" and gate["error"] == "N8 controller guard drift", "guard")
    expected = "2dd904ad4c75b4ab4ee7608dc26fac1849d7dd08226e52b232887915c7115523"
    observed = "e7dd5c7ac48f3ee14139994af82f8295b87dd257471509052889bbb2931ca62b"
    need(gate["expected_sha256"] == expected and gate["observed_sha256"] == observed and
         expected != observed and gate["matched"] is False, "controller digest comparison")
    records = doc["restricted_sha256"]
    need(set(records) == set(("lease events incident operator_rollback agent_rollback instance_view "
                              "supervisor").split()), "inventory")
    for value in records.values():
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
    print("E10-N8 incident consistent. Controller digest mismatch. No pilot, 0/10 attempted.")
    print("Restoration and deallocation recorded.")
