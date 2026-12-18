"""Descriptive E9 update and open-failure associations from audited CSVs only."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

NS = 10**9
IDENTITY = ("slot", "condition", "attempt")
WHO = IDENTITY + ("node", "uid", "index")
UPDATE = WHO + ("version", "status", "confirmed_by_end", "receipt_delay_ms",
                "worker_mark_ns", "mark_second", "eperm_prev_bin",
                "eperm_mark_bin", "eperm_next_bin")
PARTS = ("before", "containing", "after")
GROUPS = ("no_request", "unconfirmed_only", "confirmed")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        yield from csv.DictReader(stream)


def write(path, fields, rows):
    with path.open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def eperm(row):
    counts = json.loads(row["errno_counts"])
    check(all(type(x) is int and x >= 0 for x in counts.values())
          and sum(counts.values()) == int(row["failed"]), "inconsistent errno histogram")
    return counts.get("1", 0)


def update_row(who, request, origin, duration, bins):
    """Keep local clock arithmetic separate on worker and pilot."""
    status = request["activation_status"]
    mark = int(request["worker_mark_ns"]) if request["worker_mark_ns"] else None
    receipt = int(request["receipt_ns"]) if request["receipt_ns"] else None
    check((status == "observed" and mark is not None and receipt is not None)
          or (status == "no_worker_timestamp" and mark is None and receipt is not None)
          or (status == "no_matching_receipt" and mark is None and receipt is None),
          "inconsistent receipt or worker mark")
    delay = None
    if receipt is not None:
        delay = (receipt - int(request["begin_ns"])) / 1e6
        check(delay >= 0, "negative pilot receipt delay")
    confirmed = int(request["confirmed_by_end"])
    check(confirmed in (0, 1) and (not confirmed or receipt), "inconsistent receipt status")
    second = (mark-origin)//NS if mark is not None else None

    def count(delta):
        if second is not None and 0 <= second+delta < duration:
            return bins.get(second+delta, 0)
        return None

    return dict(**who, version=int(request["version"]), status=status,
                confirmed_by_end=confirmed, receipt_delay_ms=delay, worker_mark_ns=mark,
                mark_second=second, eperm_prev_bin=count(-1), eperm_mark_bin=count(0),
                eperm_next_bin=count(1))


def summarize_uid(row, adverse, requests):
    who = {k: row[k] for k in WHO}
    duration, origin = int(row["duration_s"]), int(row["worker_start_ns"])
    bins, seen, failed = {}, set(), 0
    for b in adverse:
        i = int(b["second"])
        check(i not in seen and 0 <= i < duration and
              int(b["worker_start_ns"]) == origin + i*NS and
              int(b["worker_end_ns"]) == origin + (i+1)*NS, "invalid worker second")
        seen.add(i)
        failed += int(b["failed"])
        n = eperm(b)
        if n:
            bins[i] = n
    check(failed == int(row["failed"]) and sum(bins.values()) == eperm(row),
          "UID failures do not reconcile")
    requests = sorted(requests, key=lambda x: int(x["version"]))
    check([int(x["version"]) for x in requests] == list(range(2, 2+int(row["updates_attempted"]))),
          "update version coverage")
    updates = [update_row(who, r, origin, duration, bins) for r in requests]
    delays = [r["receipt_delay_ms"] for r in updates if r["receipt_delay_ms"] is not None]
    marks = [r for r in updates if r["mark_second"] is not None]
    check(len(delays) == int(row["updates_applied"]) and
          len(updates)-len(delays) == int(row["updates_missed"]), "UID update totals")
    exposure = "confirmed" if delays else "unconfirmed_only" if updates else "no_request"
    single = len(updates) == len(marks) == 1
    out = dict(**who, exposure=exposure, attempted=int(row["attempted"]), failed=failed,
               eperm=sum(bins.values()), eperm_seconds=len(bins), updates=len(updates),
               confirmed=len(delays), marks=len(marks), single_marked_update=int(single),
               median_receipt_ms=median(delays) if delays else None)
    # Do not assign the same failed open to several closely spaced updates.
    for part in PARTS:
        out["single_eperm_"+part] = None
    out["single_last_eperm_second_minus_mark_second"] = None
    if single:
        pos = marks[0]["mark_second"]
        out["single_eperm_before"] = sum(n for i, n in bins.items() if i < pos)
        out["single_eperm_containing"] = bins.get(pos, 0)
        out["single_eperm_after"] = sum(n for i, n in bins.items() if i > pos)
        if bins:
            out["single_last_eperm_second_minus_mark_second"] = max(bins)-pos
    return out, updates


def summarize_trial(trial, uids, updates):
    check(len(uids) == int(trial["requested_pods"]), "incomplete deployment")
    for field in ("attempted", "failed"):
        check(sum(r[field] for r in uids) == int(trial[field]), "inconsistent "+field)
    check(sum(r["eperm"] for r in uids) == eperm(trial), "deployment EPERM")
    delays = [r["receipt_delay_ms"] for r in updates if r["receipt_delay_ms"] is not None]
    marks = [r for r in updates if r["mark_second"] is not None]
    check(len(updates) == int(trial["updates_attempted"]) and
          len(delays) == int(trial["updates_applied"]) and
          len(updates)-len(delays) == int(trial["updates_missed"]), "deployment update totals")
    out = {k: trial[k] for k in IDENTITY}
    out.update(requested=len(uids), offered_s=int(trial["offered"])/int(trial["duration_s"]),
               updates=len(updates), confirmed=len(delays), unconfirmed=len(updates)-len(delays),
               late=len(delays)-sum(r["confirmed_by_end"] for r in updates),
               marks=len(marks), confirmed_no_mark=len(delays)-len(marks),
               median_receipt_ms=median(delays) if delays else None,
               failed=int(trial["failed"]), eperm=eperm(trial),
               failed_uids=sum(r["failed"] > 0 for r in uids),
               eperm_uids=sum(r["eperm"] > 0 for r in uids))
    for group in GROUPS:
        members = [r for r in uids if r["exposure"] == group]
        out[group+"_uids"] = len(members)
        out[group+"_eperm_uids"] = sum(r["eperm"] > 0 for r in members)
        for key in ("attempted", "failed", "eperm"):
            out[group+"_"+key] = sum(r[key] for r in members)
    singles = [r for r in uids if r["single_marked_update"]]
    out["single_marked_uids"] = len(singles)
    for label, affected in (("eperm", True), ("no_eperm", False)):
        values = [r["median_receipt_ms"] for r in singles if bool(r["eperm"]) == affected]
        out["single_"+label+"_uids"] = len(values)
        for stat in (min, median, max):
            out["single_"+label+"_"+stat.__name__+"_receipt_ms"] = stat(values) if values else None
    for part in PARTS:
        out["single_eperm_"+part] = sum(r["single_eperm_"+part] for r in singles) if singles else None
    out["single_last_eperm_in_mark_bin_uids"] = sum(
        r["single_last_eperm_second_minus_mark_second"] == 0 for r in singles)
    return out


def analyze(root, destination):
    """Read only activity and timing tables made from the same sealed attempts."""
    by_uid = defaultdict(list)
    index = {}
    seen_slots = set()
    for r in read(root/"activity/by_uid.csv"):
        key = (r["attempt"], r["uid"])
        check(key not in index, "duplicate UID")
        by_uid[r["attempt"]].append(r)
        index[key] = r

    adverse, requests, initial = defaultdict(list), defaultdict(list), Counter()
    for path in ("activity/adverse_seconds.csv", "timing/requests.csv"):
        for r in read(root/path):
            key = (r["attempt"], r["uid"])
            check(key in index and all(r[k] == index[key][k] for k in ("slot", "node")),
                  "attempt, UID, slot or worker mismatch")
            if path.startswith("activity"):
                if int(r["failed"]):
                    adverse[key].append(r)
            elif r["event"] == "initial" and r["version"] == "1":
                initial[key] += 1
            else:
                check(r["event"] == "update", "unexpected request")
                requests[key].append(r)
    check(index and set(index) == set(initial) and set(initial.values()) == {1},
          "missing or duplicate initial decisions")
    trial_rows, uid_rows, update_rows = [], [], []
    for trial in read(root/"activity/by_trial.csv"):
        check(trial["slot"] not in seen_slots, "duplicate slot")
        seen_slots.add(trial["slot"])
        people, versions = [], []
        for r in by_uid.pop(trial["attempt"], []):
            check(all(trial[k] == r[k] for k in IDENTITY) and trial["duration_s"] == r["duration_s"],
                  "deployment mismatch")
            key = (r["attempt"], r["uid"])
            uid, updates = summarize_uid(r, adverse[key], requests[key])
            people.append(uid)
            versions.extend(updates)
        trial_rows.append(summarize_trial(trial, people, versions))
        uid_rows.extend(people)
        update_rows.extend(versions)
    check(not by_uid and trial_rows and uid_rows, "incomplete attempt coverage")
    destination.mkdir(parents=True, exist_ok=False)
    write(destination/"by_trial.csv", trial_rows[0].keys(), trial_rows)
    write(destination/"by_uid.csv", uid_rows[0].keys(), uid_rows)
    write(destination/"updates.csv", UPDATE, update_rows)
    return len(trial_rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path, help="directory with activity/ and timing/")
    p.add_argument("destination", type=Path, help="new directory for descriptive tables")
    args = p.parse_args()
    print(analyze(args.root, args.destination), "deployments checked")
