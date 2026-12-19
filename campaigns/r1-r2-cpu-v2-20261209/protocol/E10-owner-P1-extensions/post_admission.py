"""P1-B, retrospective verification of the ordinary enriched P1 control."""
from datetime import datetime, timezone
from pathlib import Path
import json

from prepare import HISTORY, REPORTS, baseline
from owner import check, digest, read, sha, wire

PREP = "5c86afa7840bc912b60904b7074a323c3e587236b5c684be061570d3aa780cd3"
VERSION = "P1-B/observational/1"
PUBLISHED = REPORTS/"P1-B.json"
UNKNOWN = {"additional_action_decision": None, "additional_process_observed": None}
EVENTS = ("reserved-model", "held", "D-P-owner", "verified-before-exec", "protected-launch",
          "recipient-verified", "lot", "device-sampled", "result-fenced",
          "termination-confirmed", "model-complete")


def epoch(t):
    return int(datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def context():
    plan, row, meta = baseline()
    timing = read(HISTORY/"03/timing.json")
    prep = REPORTS/"preparation.json"
    check(sha(prep.read_bytes()) == PREP and read(prep)["baseline"] == meta, "parent preparation")
    check(read(prep)["extension_endpoints"]["P1-B"] == UNKNOWN, "P1-B preparation scope")
    anchor = dict(schema=VERSION, parent_preparation_sha256=PREP, baseline=meta,
                  timing_sha256=sha((HISTORY/"03/timing.json").read_bytes()),
                  evidence_sha256=row["evidence_sha256"], new_hardware_trials=0,
                  additional_action_tested=False, additional_action=UNKNOWN)
    return plan, row, timing, anchor


def check_trace(x, timing, row):
    stamps = [x[k] for k in ("start_ns","first_exec_ns","last_exec_ns","leader_exit_ns","end_ns")]
    check(all(type(t) is int and t > 0 for t in stamps) and
          all(a < b for a,b in zip(stamps,stamps[1:])), "kernel time order")
    check(x["first_exec_ns"] == timing["first_exec_ns"] and
          x["leader_exit_ns"] == timing["leader_exit_ns"] and
          x["leader_exit_ns"] - x["first_exec_ns"] == x["leader_runtime_ns"], "kernel window")
    check(x["complete"] is x["withdrawn"] is True and x["simulated"] is False and
          x["dropped"] == row["observer_dropped"] == 0 and
          x["exec_count"] + x["exit_count"] == x["generated"] ==
          x["recorded"] == row["observer_records"], "coverage")
    check(x["leader_execs"] == 1 and x["after_first"] == x["exec_count"] - 1 and
          1 <= x["distinct_exec_pids"] <= x["exec_count"] and
          sum(x["exec_10s_bins"]) == x["exec_count"] and
          len(x["exec_10s_bins"]) == (x["last_exec_ns"]-x["first_exec_ns"])//10**10+1 and
          all(type(v) is int and v >= 0 for v in x["exec_10s_bins"]), "exec accounting")


def check_reports(reports):
    check(len(reports) == 45, "historical receipt count")
    prior = None
    for i, t in enumerate(reports, 1):
        check(t["sequence"] == i and t["valid"] is True and
              t["previous_digest"] == (prior["payload_digest"] if prior else None),
              "receipt order or linkage")
        check(t["conformance"] == "conform" and
              t["state"] == ("authorized" if i <= 44 else "revoked") and
              t["authorized_and_compliant"] is (i <= 44), "historical authorization state")
        check(t["eligible_at_storage"] is t["authorized_and_compliant"] and
              t["received_s"] - t["evaluated_s"] == int(i == 17), "recorded verification interval")
        age = t["evaluated_s"] - epoch(t["issued_utc"])
        sync = t["received_s"] - epoch(t["last_authorization_sync_utc"])
        check(age == t["age_s"] and 0 <= age <= 15 and 0 <= sync <= 15
              and 0 <= t["received_s"] - epoch(t["issued_utc"]) <= 15, "historical freshness")
        check(t["exec_denied"] == 0 and type(t["exec_allowed"]) is int and
              t["exec_allowed"] >= 0 and t["loss_unknown"] is False and t["dropped"] == 0,
              "counter coverage")
        if prior:
            check(epoch(t["issued_utc"]) > epoch(prior["issued_utc"]) and
                  t["received_s"] >= prior["received_s"] and
                  t["exec_allowed"] >= prior["exec_allowed"], "counter or time regression")
        prior = t
    for k in ("report_sha256","payload_digest"):
        check(len({t[k] for t in reports}) == len(reports) and
              all(len(t[k]) == 64 and bytes.fromhex(t[k]).hex() == t[k] for t in reports),
              "report commitments")


def validate(data):
    _, row, timing, anchor = context()
    check(wire(data["context"]) == wire(anchor), "P1-B scope or baseline")
    check_trace(data["observer"], timing, row)
    ts = data["reports"]
    check_reports(ts)
    check(data["published_sequences_without_receipt"] == [46,47], "receipt coverage")
    session = read(HISTORY/"P9-session.json")
    times = data["controller_utc"]
    check(set(times) == set(EVENTS) and all(epoch(times[a]) < epoch(times[b])
          for a,b in zip(EVENTS,EVENTS[1:])), "controller event order")
    published = session["events"]
    left, = [i for i,e in enumerate(published) if e.get("slot") == "P1-F-03"
             and e["event"] == "reserved-model"]
    right, = [i for i,e in enumerate(published) if e.get("slot") == "P1-F-03"
              and e["event"] == "model-complete"]
    check(left < right and all(times[e["event"]] == e["at"] for e in published[left:right+1]),
          "controller session linkage")
    lot, result = data["lot"], data["result"]
    grant, fence, revoked = ts[34], ts[41], ts[44]
    check(lot["report_sequence"] == grant["sequence"] and lot["report_sha256"] ==
          grant["report_sha256"] == row["workload"]["t_sha256"] and
          lot["outputs_sha256"] == row["workload"]["outputs_sha256"] and
          lot["inference_outputs"] == row["workload"]["inference_outputs"] == 10 and
          lot["guarded_deliveries"] == row["workload"]["key_releases"] == 1 and
          lot["reason"] == "grant" and grant["authorized_and_compliant"] is True,
          "guarded batch receipt")
    check(result["report_sequence"] == fence["sequence"] == result["previous_sequence"]+1
          and result["report_sha256"] == fence["report_sha256"] and
          fence["authorized_and_compliant"] is True, "result report")
    check(epoch(times["protected-launch"]) < epoch(times["recipient-verified"]) <=
          grant["received_s"] <= lot["begin_utc_ns"]//10**9 <= epoch(times["lot"]) <
          fence["received_s"] <= epoch(times["result-fenced"]) <
          epoch(data["revoked_utc"]) <= epoch(revoked["issued_utc"]) <=
          revoked["received_s"] < epoch(times["termination-confirmed"]), "milestone order")
    # These are values from separate instruments. The difference is descriptive.
    check(data["counter_difference"] == revoked["exec_allowed"]-data["observer"]["exec_count"],
          "counter difference")
    return True


if __name__ == "__main__":
    data = read(PUBLISHED)
    validate(data)
    paths = [Path(__file__).with_name(k) for k in
             ("post_admission.py","project_post.py","test_post_admission.py")] + [PUBLISHED]
    check(read(REPORTS/"P1-B-checksums.json") == {p.name:sha(p.read_bytes()) for p in paths},
          "publication hashes")
    print("P1-B | 45 receipt projections | T35 grant | T42 result | T45 revoked | "
          "additional command authorization unmeasured | 0 new H100 trials")
