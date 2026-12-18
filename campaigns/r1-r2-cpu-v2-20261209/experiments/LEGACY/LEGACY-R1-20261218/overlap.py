"""Offline join for one historical E4 rerun. Input contract in OVERLAP.md."""

import argparse
import json
import re
from pathlib import Path

DURATION_NS = 40_000_000_000
COUNTERS = ("generated", "emitted", "dropped")
REQUIRED_CHECKS = {"signature", "pod-uid", "node-identity", "policy-ref",
                   "decision-id", "decision-hash", "policy-hash", "policy-generation"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def identifier(value, key):
    require(type(value) is str and value and value.strip() == value, f"invalid {key}")
    return value


def number(value, key):
    require(type(value) is int and 0 <= value < 2**64, f"invalid {key}")
    return value


def bounds(obj, key):
    pair = obj[key]
    require(type(pair) is list and len(pair) == 2, f"expected two bounds for {key}")
    lo, hi = (number(v, key) for v in pair)
    require(lo <= hi, f"reversed {key}")
    return lo, hi


def rows(obj, key):
    value = obj[key]
    require(type(value) is list, f"expected array for {key}")
    return value


def check_origin(row, data):
    for key in ("attempt", "node", "boot_id"):
        require(row[key] == data[key], f"{key} mismatch")


def running_state(row, window, trial, seen_cids):
    """One uninterrupted application container must cover the entire window."""
    left, right = window
    require(row["complete"] is True, f"incomplete lifecycle for {row['uid']}")
    begin, finish = bounds(row, "observed_ns")
    require(begin <= trial[0] and finish >= right, "missing lifecycle coverage")
    result = "no"
    last_end = None
    spans = rows(row, "spans")
    for index, span in enumerate(spans):
        cid = identifier(span["cid"], "cid")
        require(cid not in seen_cids, f"duplicate container identity {cid}")
        seen_cids.add(cid)
        s_lo, s_hi = bounds(span, "start_ns")
        e_lo, e_hi = bounds(span, "end_ns")
        require(trial[0] <= s_lo < e_hi <= finish and s_hi <= finish and e_lo >= trial[0],
                f"inconsistent lifecycle for {cid}")
        require(last_end is None or last_end <= s_lo,
                f"ambiguous container order for {row['uid']}")
        last_end = e_hi
        if span["end_kind"] == "observed_running":
            require(index == len(spans) - 1 and e_lo >= right,
                    f"unresolved right censoring for {cid}")
        else:
            require(span["end_kind"] == "exit", f"invalid endpoint for {cid}")
        if s_hi <= left and e_lo >= right:
            result = "yes"
        elif s_lo <= left and e_hi >= right:
            result = "indeterminate"
    return result


def counter_deltas(data, window):
    before, after = data["before"], data["after"]
    for row in (before, after):
        check_origin(row, data)
        identifier(row["map_id"], "map_id")
    require(before["map_id"] == after["map_id"], "counter map changed")
    require(bounds(before, "read_ns")[1] <= window[0] and
            bounds(after, "read_ns")[0] >= window[1], "counter reads do not bracket window")
    delta = {}
    for key in COUNTERS:
        delta[key] = number(after[key], key) - number(before[key], key)
        require(delta[key] >= 0, f"counter decreased for {key}")
    delta["residual"] = delta["generated"] - delta["emitted"] - delta["dropped"]
    return delta


def check_verdict(verdict, *, unbound_rejection=False):
    """Require the actual verifier decisions and named checks, including failed ones."""
    checks = {}
    for row in rows(verdict, "checks"):
        name = identifier(row["name"], "check")
        require(name not in checks and type(row["passed"]) is bool, f"invalid check {name}")
        checks[name] = row["passed"]
    if unbound_rejection:
        require(verdict["valid"] is False and REQUIRED_CHECKS-checks.keys()=={"pod-uid","node-identity"}
                and checks["signature"] and all(checks[k] is False for k in ("decision-id","decision-hash","policy-hash")),
                "unconfirmed unbound rejection")
    else:
        require(REQUIRED_CHECKS <= checks.keys(), "missing binding or signature check")
    require(verdict["valid"] is all(checks.values()), "inconsistent verification result")
    require(type(verdict["authorized_and_compliant"]) is bool, "missing compliance verdict")
    return verdict["valid"]


def report_coverage(data, trial, window, uids):
    require(data["watch_complete"] is True, "incomplete report collection")
    begin, finish = bounds(data, "watch_ns")
    require(begin <= trial[0] and finish >= trial[1], "short report collection")
    pending = {}
    for item in rows(data, "evidence"):
        digest = item["sha256"]
        require(re.fullmatch("[0-9a-f]{64}", digest) and digest not in pending,
                "invalid or duplicate report digest")
        require(item["uid"] in uids, "report for unregistered UID")
        pending[digest] = item["uid"]
    valid, definite, possible, positive = set(), set(), set(), set()
    rejected = []
    for row in rows(data, "reports"):
        check_origin(row, data)
        uid = row["uid"]
        digest = row["sha256"]
        require(digest in pending and pending[digest] == uid,
                "missing, repeated or misbound report digest")
        del pending[digest]
        if not check_verdict(row["verdict"],unbound_rejection=row.get("unbound_rejection") is True):
            rejected.append(digest)
            continue
        lo, hi = bounds(row, "signed_ns")
        require(trial[0] <= lo <= hi < trial[1], "report outside trial or ambiguous trial binding")
        valid.add(uid)
        if window[0] <= lo and hi < window[1]:
            definite.add(uid)
            if row["verdict"]["authorized_and_compliant"]:
                positive.add(uid)
        if hi >= window[0] and lo < window[1]:
            possible.add(uid)
    require(not pending, "missing verifier receipt")
    return valid, definite, possible - definite, positive, sorted(rejected)


def analyze(data):
    return _analyze(data, 100)


def _analyze(data, count):
    require(data["schema"] == "legacy-e4-v1", "unexpected input schema")
    require(data["clock"] == "CLOCK_MONOTONIC", "wrong worker clock")
    for key in ("attempt", "node", "boot_id"):
        identifier(data[key], key)
    trial = bounds(data, "trial_ns")
    window = bounds(data, "window_ns")
    require(number(data["planned_ns"], "planned_ns") < window[0], "late window selection")
    require(trial[0] <= window[0] and window[1] <= trial[1] and
            window[1] - window[0] == DURATION_NS, "wrong measurement window")
    roster = rows(data, "uids")
    uids = {identifier(uid, "uid") for uid in roster}
    require(len(roster) == len(uids) == count, f"expected {count} distinct UIDs")
    seen_cids, state = set(), {}
    for row in rows(data, "lifecycles"):
        check_origin(row, data)
        uid = row["uid"]
        require(uid in uids and uid not in state, "unexpected or repeated lifecycle UID")
        state[uid] = running_state(row, window, trial, seen_cids)
    require(state.keys() == uids, "missing lifecycle")
    running = {uid for uid in uids if state[uid] == "yes"}
    uncertain = {uid for uid in uids if state[uid] == "indeterminate"}
    valid, covered, ambiguous, positive, rejected = report_coverage(data, trial, window, uids)
    return {
        "status": "evaluable", "attempt": data["attempt"], "window_ns": window,
        "node": data["node"], "boot_id": data["boot_id"], "trial_ns": trial,
        "requested": count,
        "running": len(running), "running_indeterminate": len(uncertain),
        "verified_trial": len(valid), "verified_window": len(covered),
        "verified_window_indeterminate": len(ambiguous),
        "running_and_verified_window": len(running & covered),
        "positive_window": len(positive), "reports": len(data["reports"]),
        "rejected_reports": rejected,
        "counter_read_bounds_ns": [data["before"]["read_ns"], data["after"]["read_ns"]],
        "node_counter_delta": counter_deltas(data, window),
        "by_uid": [
            {"uid": uid, "running": state[uid], "verified_trial": uid in valid,
             "verified_window": "yes" if uid in covered else
                                "indeterminate" if uid in ambiguous else "no",
             "positive_window": uid in positive}
            for uid in sorted(uids)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        output = analyze(data)
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(json.dumps({"status": "invalid_input", "reason": str(error)}))
        return 2
    print(json.dumps(output, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
