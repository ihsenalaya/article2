"""Offline consistency of the E10-N9 incident projection. Python 3.10+."""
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
         doc["session"] == "E10-N9" and doc["status"] == "held_during_excluded_pilot", "incident")
    need(doc["target"] == dict(excluded_pilot=1, formal=10, receiver="same-node-pod"), "target")
    need(doc["counts"] == dict(slot_reservations=1, pilot_attempted=1, pilot_verified=0,
                              formal_attempted=0, formal_verified=0, exported_trials=0, missing=10), "coverage")
    steps = dict.fromkeys("opened identify cache grant withhold switch restore closed".split(), 0)
    need(doc["activation"] == dict(steps=steps, driver_exit=1,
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
    need(times == sorted(times) and timing["reserved"] == "2026-12-18T23:30:40Z", "UTC order")
    c = doc["compute"]
    need(c["maximum_seconds"] == times[-1] - times[0] == 5100 and
         times[-1] - times[-2] >= c["shutdown_reserve_seconds"] == 900,
         "time cap or exit reserve")
    elapsed = c["reservation_seconds"]
    need(elapsed == Decimal("883.39") and abs(times[9] - times[0] - elapsed) < 1, "reservation interval")
    rate = c["hourly_usd"]
    need(rate == Decimal("6.98") and
         (elapsed * rate / 3600).quantize(Decimal("0.0001")) == c["estimated_usd"]
         <= c["maximum_usd"] == Decimal("9.89") and rate * 5100 / 3600 <= c["maximum_usd"], "compute")
    p = doc["pilot"]
    need(p["stage"] == "acquisition" and p["classified_documents"] == 30, "pilot")
    need([r["lot"] for r in p["grants"]] == [1, 2, 3] and
         all(r["decrypted"] and r["classified"] == 10 for r in p["grants"]), "grants")
    first, second, third = (utc(r["at"]) for r in p["grants"])
    n = p["network"]
    need(n == dict(connect_errno=1, timed_out=False, sent=False, attribution="attributed_EPERM",
                   kernel_decision=1, kernel_mode=1, kernel_retval=-1, kernel_candidates=1,
                   complete=True, received=False, receiver_loss=0, before=True, after=True,
                   local_error_ns=2000, clock="same-worker-CLOCK_MONOTONIC"), "network observation")
    k = p["lot_four"]
    need(k == dict(at="2026-12-18T23:42:34Z", lot=4, active_D=True, D_expires="2026-12-18T23:47:47Z",
                   reason="T.violation", report_sequence=79, valid=True, authorized_and_compliant=False,
                   signature_verified=True, delivered=False, broker_delivered=False, payload_received=False,
                   decrypted=False, outputs=0, without_T_would_pass=True), "service decision")
    rows = p["reports"]
    need([r["sequence"] for r in rows] == [77, 79, 84, 85, 86, 87], "T sequence")
    need([r["authorization"] for r in rows] == ["authorized"] * 3 + ["unknown", "revoked", "revoked"],
         "T authorization")
    need([r["conformance"] for r in rows] == ["conform"] + ["violation"] * 5 and
         [r["accepted_receipt"] for r in rows] == [True] * 3 + [False] * 3, "T receipts")
    for record in rows:
        pin(record["sha256"])
    need(len({r["sha256"] for r in rows}) == 6, "distinct reports")
    pre, post, last, unknown, revoked, final = [utc(r["issued_utc"]) for r in rows]
    e = doc["retirement"]
    expiry = utc(e["last_permit_expires"])
    intent = utc(e["intent_utc"])
    need(e["accepted"] is False and expiry - utc(e["last_permit_issued"]) == 15 and
         (intent - expiry) * 10**9 == e["offset_from_expiry_ns"] == 126100376, "assignment expiry")
    need(times[5] < first < second < third < pre < post < utc(k["at"]) < last < expiry < intent <
         unknown < revoked < final < times[6] < utc(k["D_expires"]), "recorded chronology")
    need(doc["hardware"] == dict(initial=1, renewals=4, verified_at_receipt=5,
                                measured_allocation=True, archived_reports=87, failed_phase="postflight",
                                replay_complete=False, physical_link_confirmed=False), "partial hardware replay")
    records = doc["restricted_sha256"]
    need(set(records) == set(("lease events operator_rollback agent_rollback instance_view held pilot_error "
                              "supervisor hardware_review sealed_incident pre_report post_report guest_record "
                              "network receipt decision fourth retirement failure").split()), "inventory")
    need(records["pre_report"] == rows[0]["sha256"] and records["post_report"] == rows[1]["sha256"],
         "report correspondence")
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
    print("E10-N9 incident consistent. One excluded pilot, 0/10 formal trials attempted.")
    print("Retirement incomplete. Physical link unconfirmed. Deallocation recorded.")
