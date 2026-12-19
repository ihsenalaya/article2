#!/usr/bin/env python3
"""Supplementary UID and verifier audit of sealed E9 trials. No cloud dependencies."""
import argparse
import csv
import hashlib
import json
import re
import tarfile
from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path


NS = 10**9
GENERATOR_SHA = "c503a16bc7a04a9fbd8741d2ba8cfa06427c19587a5f10b08c3ab47d02dafa54"
KEY = "slot condition attempt".split()
WHO = KEY + ["name", "uid", "node"]
OPS = "offered attempted missed failed close_failed successful".split()
ACTIVITY = ("attempted_any", "attempted_every", "successful_any", "successful_every")
FLAGS = ["ready", "stable", "policy_at_start", "eligible", "has_signed_bound_report",
         "eligible_signed", "active", "signed", "valid", "compliant", "any_error",
         "any_missed", "any_failed_check"]
for criterion in ACTIVITY:
    FLAGS.extend((criterion, criterion+"_eligible", criterion+"_eligible_signed"))
REPORTS = ("report_revisions signature_verified_reports verified_reports positive_reports "
           "missing_verdicts unbound_reports bad_signatures updates_attempted updates_applied updates_missed").split()
CHECKS = ["failed_checks", "reports_with_failed_checks", "invalid_results", "nonpositive_results"]
COUNTS = FLAGS + REPORTS + CHECKS + OPS
SECS = "attempted_seconds successful_seconds error_seconds missed_seconds no_success_seconds".split()
STAMPS = ["first_no_success_second", "last_no_success_second", "first_error_second", "last_error_second"]
FIELDS = {
    "by_uid": WHO + ["namespace", "index", "cri_path", "cri_sha256", "generator_version",
                     "worker_start_ns", "duration_s", "restarts"] + COUNTS + SECS + STAMPS + ["errno_counts"],
    "by_trial": KEY + ["archive_sha256", "duration_s", "requested_pods"] + COUNTS
                + ["uid_"+s for s in SECS] + STAMPS + ["errno_counts"],
    "adverse_seconds": WHO + ["second", "worker_start_ns", "worker_end_ns"] + OPS + ["first_errno", "errno_counts"],
    "verifier_failures": WHO + ("reported_uid sequence rv generation version in_window pilot_receipt_ns "
        "pilot_begin_ns pilot_verdict_ns receipt_elapsed_ns begin_elapsed_ns verdict_elapsed_ns "
        "latest_request_version latest_request_ns latest_active_receipt_ns "
        "bound signature_check_passed signature_verified verifier_valid authorized_and_compliant rc issue check message").split(),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def get(path):
    return json.loads(path.read_bytes())


def histogram(counts):
    return json.dumps(dict(counts), sort_keys=True, separators=(",", ":"))


def checksum(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024*1024), b""):
        h.update(block)
    return h.hexdigest()


def pilot(stream, reports, uids, slot):
    """Keep only receipt identities and failed verdict details. Drop large policy objects immediately."""
    digest, start, closed = hashlib.sha256(), None, None
    ready, created, placed = {}, set(), set()
    for line in iter(lambda: stream.readline(8*1024*1024), b""):
        check(line.endswith(b"\n"), "oversize or unterminated pilot line")
        digest.update(line)
        row = json.loads(line)
        if row["kind"] == "schedule":
            check(start is None and row["duration_s"] == slot["duration_s"]
                  and row["updates"] == slot["updates"], "bad or duplicate schedule")
            start = row["start_ns"]
        if row["kind"] == "offset" and row["label"] == "ready":
            lo, hi = row["lo_ns"], row["hi_ns"]
            check(0 <= hi-lo <= 50_000_000 and row["node"] not in ready, "invalid arming offset")
            ready[row["node"]] = (lo+hi)//2
        if row["kind"] == "created":
            name = row["name"]
            check(name not in created and uids[name]["uid"] == row["uid"], "created UID mismatch")
            created.add(name)
        if row["kind"] == "pod":
            meta, spec = row["obj"]["metadata"], row["obj"]["spec"]
            name = meta["name"]
            check(meta["namespace"] == slot["namespace"] and meta["uid"] == uids[name]["uid"],
                  "watch namespace or UID mismatch")
            if spec.get("nodeName"):
                check(spec["nodeName"] == uids[name]["node"], "watch node mismatch")
                placed.add(name)
        if row["kind"] == "closed":
            closed = row["verdicts"]
        if row["kind"] == "report":
            m = row["obj"]["metadata"]
            rec = reports.get((m["name"], str(m["resourceVersion"])))
            if rec is not None and row["mono_ns"] == int(rec["at_ns"]):
                rec["reported_uid"] = row["obj"].get("status", {}).get("podUID")
        if row["kind"] != "verdict":
            continue
        key = row["name"], str(row["rv"])
        check(key in reports and "verdict" not in reports[key], f"unmatched or duplicate verdict {key}")
        rec = reports[key]
        check(int(rec["at_ns"]) == row["received"] <= row["begin_ns"] <= row["mono_ns"]
              and int(rec["verdict_ns"]) == row["mono_ns"], f"verdict times {key}")
        result = row["result"]
        failed = [(q["name"], q.get("message", "")) for q in result["checks"] if q["passed"] is False]
        signature = [q["passed"] for q in result["checks"] if q["name"] == "signature"]
        rec["verdict"] = dict(rc=row["rc"], pilot_begin_ns=row["begin_ns"], pilot_verdict_ns=row["mono_ns"],
                              signature_check_passed=int(signature == [True]),
                              verifier_valid=int(result["valid"]),
                              authorized_and_compliant=int(result["authorized_and_compliant"]))
        rec["failed"] = failed
    check(start is not None and closed == sum("verdict" in r for r in reports.values()),
          "missing schedule or incomplete pilot export")
    check(created == placed == set(uids), "incomplete Pod linkage")
    return digest.hexdigest(), start, ready


def check_generator(rec, slot, identity):
    name = identity["name"]
    plan = rec["plan"]
    i = int(name.rsplit("-",1)[1])
    expected = dict(population=slot["pods"], rate=slot["rate"], warmup_s=slot["warmup_s"],
                    duration_s=slot["duration_s"], tail_s=5, index=i, start_ns=plan["start_ns"])
    uri = f"{slot['namespace']}_{name}_{identity['uid']}/probe/0.log"
    check(rec["uid"] == identity["uid"] and rec["cri"]["path"] == uri and
          re.fullmatch("[0-9a-f]{64}",rec["cri"]["sha256"]), f"{name}: UID or CRI path")
    check(rec["ready"]["version"] == 2, f"{name}: generator version")
    check(rec["index"] == rec["armed"]["index"] == i and plan == expected, f"{name}: generator plan")
    origin = plan["start_ns"] - plan["warmup_s"]*NS
    check(rec["armed"]["mono_ns"] <= rec["armed"]["origin_ns"] == origin, f"{name}: arming")
    end = plan["duration_s"] + plan["tail_s"]
    check(len(rec["cri"]["timestamps"]) == len(rec["seconds"])+1 and
          rec["done"]["completed_s"] == len(rec["seconds"]) == end + plan["warmup_s"] and
          rec["done"]["interrupted"] is False, f"{name}: truncated CRI sequence")
    for second, row in enumerate(rec["seconds"], -plan["warmup_s"]):
        offset = (i - (second+plan["warmup_s"])*plan["rate"]) % plan["population"]
        offered = max(0, 1 + (plan["rate"] - 1 - offset) // plan["population"])
        check(row["second"] == second and row["offered"] == offered, f"{name}: wrong offered schedule")
    return dict(namespace=slot["namespace"], index=i, cri_path=uri, cri_sha256=rec["cri"]["sha256"],
                generator_version=2, worker_start_ns=plan["start_ns"])


def activity(rec, duration, identity, write):
    """Count measurement bins only. A successful open is independent of close errors."""
    check(rec["uid"] == identity["uid"] and not rec["errors"], "generator UID or health mismatch")
    plan = rec["plan"]
    check(plan["duration_s"] == duration, "generator duration mismatch")
    rows = [r for r in rec["seconds"] if r["phase"] == "measure"]
    check([s["second"] for s in rows] == list(range(duration)), "incomplete measurement window")
    totals, errors, empty, errno = Counter(), [], [], Counter()
    for r in rows:
        i = r["second"]
        counts = {k: r[k] for k in OPS[:-1]}
        counts["successful"] = r["attempted"]-r["failed"]
        check(r["start_ns"] == plan["start_ns"]+i*NS and r["end_ns"] == r["start_ns"]+NS,
              "inconsistent generator boundary")
        check(all(type(n) is int and n >= 0 for n in counts.values()) and
              r["attempted"]+r["missed"] == r["offered"] and
              sum(r["errno_counts"].values()) == r["failed"], "inconsistent operation counts")
        totals.update(counts)
        errno.update(r["errno_counts"])
        totals["attempted_seconds"] += int(bool(r["attempted"]))
        totals["missed_seconds"] += int(bool(r["missed"]))
        if not counts["successful"]:
            empty.append(i)
        if r["failed"] or r["close_failed"]:
            errors.append(i)
        if not counts["successful"] or r["missed"] or r["failed"] or r["close_failed"]:
            write(dict(**identity, second=i, worker_start_ns=r["start_ns"], worker_end_ns=r["end_ns"],
                       **counts, first_errno=r["first_errno"], errno_counts=histogram(r["errno_counts"])))
    totals.update(successful_seconds=duration-len(empty), error_seconds=len(errors),
                  no_success_seconds=len(empty), any_error=int(bool(errors)), any_missed=int(bool(totals["missed"])),
                  attempted_any=int(totals["attempted_seconds"] > 0),
                  attempted_every=int(totals["attempted_seconds"] == duration),
                  successful_any=int(len(empty) < duration), successful_every=int(not empty))
    return dict(**totals, first_no_success_second=min(empty, default=None), last_no_success_second=max(empty, default=None),
                first_error_second=min(errors, default=None), last_error_second=max(errors, default=None),
                errno_counts=histogram(errno))


def archive(path, manifest, reports, uids, slot, metrics, write):
    """Read each member once. Never extract paths or load the full watch into memory."""
    with path.open("rb") as stream:
        check(checksum(stream) == manifest["sha256"], f"archive digest {path}")
    seen, generators, start, plans, ready = set(), {}, None, {}, {}
    with tarfile.open(path, "r|gz") as src:
        for member in src:
            name = member.name
            check(member.isfile() and name not in seen and name in manifest["members"], "unexpected member")
            seen.add(name)
            with src.extractfile(member) as f:
                if name == "pilot.jsonl":
                    digest, start, ready = pilot(f, reports, uids, slot)
                elif name in ("a-load.json", "b-load.json", "slot.json", "metrics.json", "a-plan.json", "b-plan.json"):
                    check(member.size <= 64 * 1024**2, f"oversize {name}")
                    data = f.read()
                    digest = hashlib.sha256(data).hexdigest()
                    obj = json.loads(data)
                    del data
                    if name in ("slot.json", "metrics.json"):
                        check(obj == (slot if name == "slot.json" else metrics), f"{name} mismatch")
                    elif name.endswith("-plan.json"):
                        plans["runtimeguard-worker-"+name[0]] = obj
                    else:
                        check(obj["ok"], "load collection failed")
                        for pod, rec in obj["pods"].items():
                            check(pod in uids and pod not in generators and
                                  uids[pod]["node"] == "runtimeguard-worker-"+name[0], "worker placement")
                            link = check_generator(rec, slot, uids[pod])
                            generators[pod] = {**link, **activity(rec, slot["duration_s"], uids[pod], write)}
                    del obj
                else:
                    digest = checksum(f)
                check(digest == manifest["members"][name], f"member digest {name}")
    check(seen == manifest["members"].keys() and {"slot.json", "metrics.json", "pilot.jsonl"} <= seen
          and generators.keys() == uids.keys(), "missing archived data")
    check(plans.keys() == ready.keys() == set(slot["names"].values()), "worker plans and anchors")
    for node, plan in plans.items():
        pods = [dict(index=i, name=n) for i, n in enumerate(sorted(uids)) if uids[n]["node"] == node]
        expected = dict(population=slot["pods"], rate=slot["rate"], warmup_s=slot["warmup_s"],
                        duration_s=slot["duration_s"], tail_s=5, pods=pods, start_ns=start+ready[node])
        check(plan == expected and all(generators[p["name"]]["worker_start_ns"] == plan["start_ns"] for p in pods),
              f"{node}: plan or start offset mismatch")
    return start, generators


def verification(reports, requests, identity, start, end, write):
    stats = Counter(dict.fromkeys(CHECKS, 0))
    requests.sort(key=lambda r: int(r["at_ns"]))
    last = -1
    for r in sorted(reports, key=lambda x: int(x["at_ns"])):
        at = int(r["at_ns"])
        check("reported_uid" in r and int(r["in_window"]) == (start <= at < end),
              "unlinked report or inconsistent window")
        while last+1 < len(requests) and int(requests[last+1]["at_ns"]) <= at:
            last += 1
        req = requests[last] if last >= 0 else {}
        v = r.get("verdict", {})
        failed = r.get("failed", [])
        if start <= at < end:
            stats["report_revisions"] += 1
            linked = (r["bound"] == "1" and r["reported_uid"] == identity["uid"]
                      and v.get("signature_check_passed") == 1)
            check(int(r["signature_verified"]) == int(linked), "signed report reconciliation")
            stats["signature_verified_reports"] += int(linked)
            stats["failed_checks"] += len(failed)
            stats["reports_with_failed_checks"] += int(bool(failed))
            stats["invalid_results"] += int(v.get("verifier_valid") == 0)
            stats["nonpositive_results"] += int(v.get("authorized_and_compliant") == 0)
        issues = [("failed_check", k, message) for k, message in failed]
        if not v:
            issues.append(("missing_verdict", "", ""))
        elif not failed and not v["verifier_valid"]:
            issues.append(("invalid_verdict", "", ""))
        elif not failed and not v["authorized_and_compliant"]:
            issues.append(("not_authorized_and_compliant", "", ""))
        if not issues and r["bound"] != "1":
            issues.append(("unbound", "", ""))
        for issue, key, msg in issues:
            write(dict(**identity, **v, reported_uid=r["reported_uid"], sequence=r["sequence"], rv=r["rv"],
                       generation=r["generation"], version=r["version"], in_window=r["in_window"],
                       pilot_receipt_ns=at, receipt_elapsed_ns=at-start,
                       begin_elapsed_ns=v["pilot_begin_ns"]-start if v else None,
                       verdict_elapsed_ns=v["pilot_verdict_ns"]-start if v else None,
                       latest_request_version=req.get("version"), latest_request_ns=req.get("at_ns"),
                       latest_active_receipt_ns=req.get("active_receipt_ns"), bound=r["bound"],
                       signature_verified=r["signature_verified"], issue=issue, check=key, message=msg))
    stats["any_failed_check"] = int(stats["failed_checks"] > 0)
    return stats


def analyze_trial(d, result, plan, writers):
    slot = get(d/"slot.json")
    release = get(d/"release.json")
    check(get(d.parent/"preflight.json")["generator_sha256"] == GENERATOR_SHA, "generator digest")
    check(release["verified_absent"] and release["namespace"] == slot["namespace"] and
          slot["attempt"] == result["attempt"] == d.name and slot["pilot"] is False
          and all(str(slot[k]) == v for k,v in plan.items()), "unsealed or mismatched trial")
    token = d.name.rsplit("-",1)[1]
    check(re.fullmatch("[0-9a-f]{12}", token) and d.name == f"slot-{slot['slot']}-{token}"
          and slot["namespace"] == "run-rgs-e9-"+token and slot["placement"] in ("A","AB"), "attempt identity")
    roles = slot["placement"].lower()
    expected = {f"rgs-e9-{token}-{i:03d}": "runtimeguard-worker-"+roles[i%len(roles)] for i in range(slot["pods"])}
    check(slot["names"] == expected, "index or worker differs from frozen placement")
    manifest = get(d/"manifest.json")
    trial = {k: slot[k] for k in KEY}
    for file in ("uid.csv", "events.csv"):
        with (d/file).open("rb") as stream:
            check(checksum(stream) == manifest["members"][file], f"sidecar digest {file}")
    identities, states, reports, requests = {}, {}, {}, defaultdict(list)
    with (d/"uid.csv").open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            name = row["name"]
            check(name not in states and slot["names"][name] == row["node"], "UID roster mismatch")
            states[name] = row
            identities[name] = dict(**trial, name=name, uid=row["uid"], node=row["node"])
    check(len(states) == len({x["uid"] for x in states.values()}) == len(slot["names"]) == slot["pods"],
          "duplicate or missing UID")
    with (d/"events.csv").open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            name = row["name"]
            check(row["uid"] == states[name]["uid"] and row["node"] == states[name]["node"], "event binding")
            if row["event"] == "report":
                key = name, row["rv"]
                check(key not in reports, "duplicate report")
                reports[key] = row
            else:
                requests[name].append(row)
    metrics = result["metrics"]
    start, load = archive(d/"raw.tar.gz", manifest, reports, identities, slot, metrics, writers["adverse_seconds"])
    duration = slot["duration_s"]
    end = start + duration*NS
    by_name = defaultdict(list)
    for (name, _), report in reports.items():
        by_name[name].append(report)
    sums, errno, stamps = Counter(), Counter(), {}
    for name in sorted(states):
        state = states[name]
        counters = verification(by_name[name], requests[name], identities[name], start, end, writers["verifier_failures"])
        for key in ("report_revisions", "signature_verified_reports"):
            check(counters.pop(key, 0) == int(state[key]), "report-level UID reconciliation "+key)
        row = dict(**identities[name], duration_s=duration, **load[name], **counters)
        for key in ("ready", "stable", "policy_at_start", "restarts", "active", "signed", "valid", "compliant", *REPORTS):
            row[key] = int(state[key])
        row["eligible"] = eligible = int(row["ready"] and row["stable"] and row["policy_at_start"])
        row["has_signed_bound_report"] = signed = int(row["signature_verified_reports"] > 0)
        row["eligible_signed"] = eligible * signed
        for field in ACTIVITY:
            row[field+"_eligible"] = row[field] * eligible
            row[field+"_eligible_signed"] = row[field] * eligible * signed
        check(row["successful_every"] == int(state["successful_each_second"])
              and row["successful_every_eligible"] == row["active"]
              and row["successful_every_eligible_signed"] == row["signed"], "principal classification mismatch")
        sums.update({k: row[k] for k in COUNTS+SECS})
        errno.update(json.loads(row["errno_counts"]))
        for key in STAMPS:
            if row[key] is not None:
                combine = min if key.startswith("first") else max
                stamps[key] = combine(stamps.get(key, row[key]), row[key])
        writers["by_uid"](row)
    for k in OPS:
        check(sums[k] == metrics[("achieved" if k == "successful" else k)+"_ops"], "operation total "+k)
    for k in ("active","signed","valid","compliant","ready","stable"):
        check(sums[k] == metrics[k+"_pods"], "population total "+k)
    for k in REPORTS:
        check(sums[k] == metrics[k], "report or update total "+k)
    writers["by_trial"](dict(**trial, archive_sha256=manifest["sha256"], duration_s=duration,
                            requested_pods=slot["pods"], **{k:sums[k] for k in COUNTS},
                            **{"uid_"+k:sums[k] for k in SECS}, **stamps, errno_counts=histogram(errno)))


def audit(root, destination):
    with (root/"roster.csv").open(encoding="utf-8-sig", newline="") as src:
        rows = list(csv.DictReader(src))
    plan = {row["slot"]:row for row in rows}
    check(plan and len(plan) == len(rows), "invalid roster")
    selected = {}
    for path in sorted((root/"sessions").glob("*/*/result.json")):
        result = get(path)
        if result["pilot"] or result["status"] != "ok":
            continue
        slot = result["slot"]
        check(slot in plan and slot not in selected, f"unknown or duplicate formal slot {slot}")
        selected[slot] = path.parent
    destination.mkdir(parents=True, exist_ok=False)
    with ExitStack() as stack:
        writers = {}
        for name, fields in FIELDS.items():
            stream = stack.enter_context((destination/(name+".csv")).open("x", encoding="utf-8", newline=""))
            w = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
            w.writeheader()
            writers[name] = w.writerow
        for slot in plan:
            if slot in selected:
                d = selected[slot]
                analyze_trial(d, get(d/"result.json"), plan[slot], writers)
    return len(selected), len(plan)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="published E9 series root containing roster.csv and sessions/")
    parser.add_argument("destination", type=Path, help="new directory for the four supplementary tables")
    args = parser.parse_args()
    count, planned = audit(args.root, args.destination)
    print(f"Audited {count}/{planned} evaluable formal slots. Pilots and invalid attempts excluded.")
