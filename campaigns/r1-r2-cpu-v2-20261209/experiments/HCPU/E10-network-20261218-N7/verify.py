"""Offline consistency of the E10-N7 incident projection. Python 3.10+."""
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
         doc["session"] == "E10-N7" and doc["status"] == "held_during_excluded_pilot", "incident")
    need(doc["target"] == dict(excluded_pilot=1, formal=10, receiver="same-node-pod"), "target")
    need(doc["counts"] == dict(slot_reservations=1, pilot_attempted=1, pilot_verified=0,
                              formal_attempted=0, formal_verified=0, exported_trials=0, missing=10), "coverage")
    steps = dict.fromkeys("opened identify cache grant withhold switch restore closed".split(), 0)
    need(doc["activation"] == dict(prior_agent_start_log_bytes=0, prior_agent_restoration_reported=True,
                                  enforcement_mode_reported="enforce", steps=steps, driver_exit=1,
                                  operational_success=False), "activation")
    state = "PowerState/deallocated"
    need(doc["closure"] == dict(manager_restored=True, agent_restored=True,
                               full_restoration_confirmed=True, command_state=state,
                               instance_view=state, supervisor_state=state), "closure")
    timing = doc["timing_utc"]
    labels = ("reserved start_requested running deployed pilot_intent protected_launch manager_restored "
              "agent_restored closing off instance_view supervision guard cap").split()
    need(set(timing) == set(labels), "event coverage")
    times = [utc(timing[k]) for k in labels]
    need(times == sorted(times) and timing["reserved"] == "2026-12-18T22:48:44Z", "UTC order")
    c = doc["compute"]
    need(c["maximum_seconds"] == times[-1] - times[0] == 4500 and
         times[-1] - times[-2] >= c["shutdown_reserve_seconds"] == 900,
         "time cap or exit reserve")
    elapsed = c["reservation_seconds"]
    need(elapsed == Decimal("891.66") and abs(times[9] - times[0] - elapsed) < 1, "reservation interval")
    rate = c["hourly_usd"]
    need(rate == Decimal("6.98") and
         (elapsed * rate / 3600).quantize(Decimal("0.0001")) == c["estimated_usd"]
         <= c["maximum_usd"] == Decimal("8.73") and rate * 4500 / 3600 <= c["maximum_usd"], "compute")
    p = doc["pilot"]
    need(p["stage"] == "acquisition" and p["resolution"] == "inconclusive" and
         p["private_response_timeout"] is True and p["transaction_close_missing"] is True, "hold")
    need(p["guest"] == dict(connect_errno=1, sent=False, timed_out=False), "guest")
    need(all(p[name] is None for name in ("attributed_denial", "receiver_effect", "lot_four_grant",
                                         "lot_four_key_denial", "lot_four_decryption")), "unproven outcome")
    need([r["lot"] for r in p["grants"]] == [1, 2, 3], "observed grants")
    first, second, third = (utc(r["at"]) for r in p["grants"])
    for name, sequence in (("pre_T", 75), ("post_T", 76)):
        t = p[name]
        need(t["sequence"] == sequence and t["authorization"] == "authorized" and
             t["conformance"] == "conform", "T state")
    e = doc["expiry_utc"]
    need(e["signed_assignment_renewals"] == 29 and e["frame_index"] == 10, "renewal or frame")
    need(utc(e["last_assignment_expires"]) - utc(e["last_assignment_issued"]) == 15, "assignment window")
    need(times[4] <= utc(e["D_issued"]) <= times[5] < first < second < third <
         utc(e["last_assignment_issued"]) < utc(p["pre_T"]["issued_utc"]) <
         utc(p["post_T"]["issued_utc"]) < utc(e["frame_issued"]) < utc(e["last_assignment_expires"]) <
         utc(e["first_pilot_agent_expiry_error"]) < utc(e["held_during_finalization"]) <
         times[6] < utc(e["D_expires"]), "recorded chronology")
    need(doc["hardware"] == dict(initial=1, renewals=4, verified_at_receipt=5,
                                measured_allocation=True, archived_reports=77, failed_phase="postflight",
                                replay_complete=False, physical_link_confirmed=False), "partial hardware replay")
    records = doc["restricted_sha256"]
    need(set(records) == set(("lease events activation_stdout operator_rollback agent_rollback instance_view "
                              "held pilot_error supervisor hardware_review sealed_incident pre_report "
                              "post_report guest_record").split()), "inventory")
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
    print("E10-N7 incident consistent. One pilot held, 0/10 attempted. Network inconclusive.")
    print("Physical link unconfirmed. Restoration and deallocation recorded.")
