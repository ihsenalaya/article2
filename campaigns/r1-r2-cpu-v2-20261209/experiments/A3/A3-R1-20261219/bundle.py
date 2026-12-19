"""Reproduce the A3 study from the released archives without cluster or cloud access."""
import argparse
import collections
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import tarfile

import a3_analysis
import history
import plan
import timing

ROOT = Path(__file__).resolve().parent
A, B = "runtimeguard-worker-a", "runtimeguard-worker-b"
PILOT, CP = "runtimeguard-pilot", "runtimeguard-control-plane"
ROLES = {A, PILOT, CP}
OFF = "VM deallocated"
PILOT_SLOTS = (1, 11)
KEYS = ("id", "phase", "slot", "concurrency", "repetition", "retry_of")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def get(path):
    need(path.is_file() and not path.is_symlink(), "missing or linked " + str(path))
    return json.loads(path.read_bytes(), object_pairs_hook=timing.unique)


def instant(t):
    need(type(t) in (float, int) and math.isfinite(t) and t >= 0, "invalid time")
    return t


def table(path, rows):
    need(rows, "empty " + path.name)
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, sort_keys=True, separators=(",", ":"), allow_nan=False)
                             if isinstance(v, (list, tuple, dict)) else v for k, v in row.items()})


def power(session):
    path = session/"power.jsonl"
    need(path.is_file() and not path.is_symlink(), "missing power journal")
    logs = [json.loads(line, object_pairs_hook=timing.unique) for line in path.read_bytes().splitlines()]
    need(len(logs) >= 3, "incomplete power journal")
    first, last = logs[0], logs[-1]
    lease, = [r for r in logs if "reservation" in r]
    need(first["session"] == session.name and first["initial"] == dict.fromkeys(ROLES | {B}, OFF)
         and lease["reservation"] == "A3" and len(lease["roles"]) == 3 and set(lease["roles"]) == ROLES,
         "A3 reservation")
    hourly = float(lease["hourly"])
    need(math.isfinite(hourly) and hourly > 0 and 2100 <= instant(lease["limit"]) <= 21600,
         "reservation limits")
    previous = 0
    latest = None
    for entry in logs:
        need(previous <= instant(entry["utc"]) and instant(entry["elapsed"]) <= lease["limit"],
             "reservation chronology")
        previous = entry["utc"]
        for key in ("views", "inventory"):
            if key in entry:
                latest = entry[key]
                need(set(latest) == ROLES | {B} and latest[B] == OFF, "worker B or inventory")
        need(set(entry.get("deallocation_requested", [])) <= ROLES, "unexpected deallocation target")
    expected = dict.fromkeys(ROLES, "PowerState/deallocated")
    need(first["utc"] < last["utc"] and last["confirmed"] == expected
         and last["totals"]["pending"] is None and sum("confirmed" in r for r in logs) == 1
         and latest == first["initial"], "Azure release")
    confirmations = [entry[key] for entry in logs for key in ("instance_views", "recovery_views")
                     if key in entry]
    need(confirmations and confirmations[-1] == expected, "missing final instance views")
    return logs, dict(session=session.name, opened=first["utc"], released=last["utc"],
                      elapsed_s=last["elapsed"], roles=sorted(ROLES), deallocated=len(expected),
                      hourly=lease["hourly"], estimate_usd=hourly*last["elapsed"]/3600)


def reservation(session):
    logs, row = power(session)
    setup = (session/"setup.json").exists()
    held = (session/"hold.json").exists()
    staged = (session/"restored.json").exists()
    need(setup or held or staged, "unexplained admission failure")
    need(not setup or staged, "missing restoration record")
    restored = False
    if staged:
        ready = get(session/"restored.json")
        restored = ready["restored"] is True and ready["cpu"] == 8 and not ready.get("errors")
        actions = [item for item in logs if item.get("action") == "restore"]
        need(restored and actions and actions[-1]["rc"] == 0, "restoration to eight CPUs")
        need(not any("deallocation_requested" in r and r["utc"] < actions[-1]["utc"] for r in logs),
             "deallocation before restoration")
        row["restored_utc"] = actions[-1]["utc"]
    row.update(setup=setup, held=held, restored=restored)
    if setup or (session/"preflight.json").exists():
        pre = get(session/"preflight.json")
        worker, pilot = pre["worker_boot"], pre["pilot_boot"]
        need(worker == pre["hosts"][A]["boot"] and pilot == pre["hosts"][PILOT]["boot"]
             and worker and pilot and worker != pilot, "participant boot identity")
        row.update(worker_boot=worker, pilot_boot=pilot)
        if setup:
            config = get(session/"setup.json")
            hotplug = get(session/"cpu-limit.json")
            undo = get(session/"cpu-restore.json")
            need(hotplug["boot"] == undo["boot"] == worker and
                 hotplug["operation"] == "limit" and undo["operation"] == "restore"
                 and hotplug["online_before"] == undo["online_after"] == "0-7"
                 and hotplug["online_after"] == undo["online_before"] == "0-1"
                 and hotplug["prior"] == undo["after"] and hotplug["prior"]
                 and hotplug["after"] == undo["prior"]
                 and hotplug["after"] == {k: v % 2 for k, v in hotplug["prior"].items()},
                 "worker CPU and interrupt assignments")
            row["channels"] = len(hotplug["prior"])
            row["moved_channels"] = sum(v >= 2 for v in hotplug["prior"].values())
            need(config["session"] == session.name and config["boot"] == worker
                 and config["worker"] == A and config["cpu"] == 2 and config["online"] == "0-1"
                 and config["template_sha256"] == config["patch"]["sha256"]
                 and "--lsm-path=/dev/null" in config["flags"], "two-CPU audit setup")
            initial = pre["baseline"]
            steps = ready["steps"]
            for snap in (initial, steps["worker"], steps["capacity"]):
                need(snap["boot"] == worker and snap["worker"] == A and snap["cpu"] == 8
                     and snap["online"] == "0-7", "eight-CPU baseline")
            template = steps["agent_template"]
            need(template["uid"] == config["patch"]["uid"]
                 and template["original"] == template["sha256"] == config["patch"]["original"]
                 and steps["baseline"]["original_agent"]["image"] == initial["original_agent"]["image"]
                 and all(steps[k] is True for k in (A, PILOT, "image_removed")), "restored configuration")
            row.update(cpu_before=initial["cpu"], cpu_during=config["cpu"], cpu_after=ready["cpu"])
        for label in ("admission", "closure"):
            if any((session/"clocks").glob(label+"*.json")):
                record = timing.check_burst(session, label, worker, pilot)
                if label == "closure" and setup:
                    need(timing.same(record, ready["steps"]["clock"]), "closure clock record")
                row[label+"_width_ns"] = record["width_ns"]
                row[label+"_observed"] = record["observed"]
    return row


def replay(attempt):
    # Defer the full archive reader until all power journals have passed.
    import verify
    return verify.replay(attempt)


def observation(archive, result):
    """Count Pod creations and API log reads, including those from excluded waves."""
    created = {}
    reads = collections.Counter()
    errors = 0
    with tarfile.open(archive, "r:gz") as raw:
        logs = [m for m in raw if m.name.removeprefix("./") == "pilot.jsonl"]
        need(len(logs) <= 1, "duplicate pilot log")
        if logs:
            member, = logs
            need(member.isfile(), "pilot log type")
            with raw.extractfile(member) as stream:
                for line in stream:
                    row = json.loads(line, object_pairs_hook=timing.unique)
                    kind = row["kind"]
                    if kind == "created":
                        need(row["name"] not in created, "duplicate creation")
                        created[row["name"]] = row["uid"]
                    if kind in ("log", "log_error"):
                        reads[row["name"]] += 1
                        errors += int(kind == "log_error" or row.get("status") != 200)
    need(type(result["created"]) is int and len(created) == result["created"] <= result["concurrency"]
         and len(set(created.values())) == len(created) and set(reads) <= set(created),
         "creation or log coverage")
    return created, dict(requested=result["concurrency"], created=len(created),
                         log_attempts=sum(reads.values()), pods_with_read=len(reads),
                         reads_after_first=sum(reads.values())-len(reads), log_transport_errors=errors,
                         created_uids=sorted(created.values()))


def attempts(session, booking):
    folder = session/"attempts"
    if not folder.exists():
        return []
    need(folder.is_dir() and not folder.is_symlink(), "invalid attempts folder")
    out = []
    for path in folder.iterdir():
        need(booking["setup"] and path.is_dir() and not path.is_symlink()
             and re.fullmatch("[0-9a-f]{12}", path.name), "unqualified attempt directory")
        req, result = get(path/"plan.json"), get(path/"result.json")
        need(req["id"] == path.name and req["phase"] in ("pilot", "primary")
             and result["status"] in ("accepted", "excluded")
             and timing.same([req[k] for k in KEYS], [result[k] for k in KEYS]), "attempt identity")
        slot = req["slot"]
        need(type(slot) is int and 1 <= slot <= 15 and
             timing.same({k: req[k] for k in ("slot", "concurrency", "repetition")},
                         plan.slots()[slot-1]), "wave position")
        need(booking["opened"] <= instant(req["start_utc"]) <= instant(result["utc"]) <= booking["restored_utc"],
             "attempt outside reservation")
        out.append((path, req, result))
    return sorted(out, key=lambda a: a[1]["start_utc"])


def qualified(path, result, raw, created, booking):
    need(result["status"] == "accepted" and timing.same(raw, get(path/"qualified.json")),
         "qualified results differ from replay")
    rows, details, clocks = raw["rows"], raw["details"], raw["clocks"]
    n = result["concurrency"]
    need(len(rows) == len(details) == len(created) == n
         and {r["name"]: r["uid"] for r in rows} == created
         and {r["name"]: r["uid"] for r in details} == created, "inconsistent Pod coverage")
    by_uid = {r["uid"]: r for r in details}
    for r in rows:
        need(r["attempt"] == path.name and r["boot_id"] == booking["worker_boot"]
             and all(r[k] == result[k] for k in ("repetition", "concurrency"))
             and all(r[k] == by_uid[r["uid"]][k] for k in ("tp_ns", "ts_ns", "tr_ns")),
             "Pod measurement identity")
    need([c["label"] for c in clocks] == ["before", "during", "after"]
         and all(c["worker_boot_id"] == booking["worker_boot"] and c["pilot_boot_id"] == booking["pilot_boot"]
                 for c in clocks) and clocks[1]["during"] > 0, "clock identity or coverage")
    return rows, by_uid, clocks


def replay_all(root):
    roster_file = root/"roster.csv" if (root/"roster.csv").exists() else ROOT/"roster.csv"
    need(roster_file.read_bytes() == plan.encode(), "roster mismatch")
    sessions = sorted((root/"sessions").iterdir())
    bookings, archives, trials = [], [], []
    for session in sessions:
        need(session.is_dir() and not session.is_symlink(), "invalid session")
        booking = reservation(session)
        if bookings:
            need(bookings[-1]["released"] < booking["opened"], "overlapping reservations")
        bookings.append(booking)
    data = {"times": [], "clocks": [], "observation": []}
    attempts_seen, pods_seen = set(), set()
    identities = collections.defaultdict(set)
    last_end = {}
    primary_slot, primary_prior = 1, None
    for session, booking in zip(sessions, bookings):
        calibration = get(session/"calibrated.json") if (session/"calibrated.json").exists() else None
        pilots = []
        pilot_prior = None
        previous = booking["opened"]
        for path, req, result in attempts(session, booking):
            slot, phase = req["slot"], req["phase"]
            need(path.name not in attempts_seen and previous <= req["start_utc"], "duplicate or overlapping attempts")
            attempts_seen.add(path.name)
            previous = result["utc"]
            if phase == "pilot":
                need(len(pilots) < len(PILOT_SLOTS) and slot == PILOT_SLOTS[len(pilots)]
                     and req["retry_of"] == pilot_prior, "pilot order or retry lineage")
            else:
                need(calibration is not None and len(pilots) == 2 and
                     instant(calibration["utc"]) <= req["start_utc"], "primary before calibration")
                need(slot == primary_slot and req["retry_of"] == primary_prior, "primary order or retry lineage")
            raw = replay(path)
            archive = path/"raw.tar.gz"
            need(archive.is_file() and not archive.is_symlink(), "missing or linked archive")
            created, observed = observation(archive, result)
            need(pods_seen.isdisjoint(created.values()), "reused Pod UID")
            pods_seen.update(created.values())
            meta = dict(session=session.name, attempt=path.name, phase=phase, slot=slot,
                        concurrency=req["concurrency"], repetition=req["repetition"])
            entry = dict(**meta, result=result["status"], reason=result.get("reason"),
                         retry_of=req["retry_of"], requested=req["concurrency"], created=result["created"],
                         start=req["start_utc"], end=result["utc"], path=archive.relative_to(root).as_posix(),
                         sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), cleanup_utc=None)
            if result["status"] == "accepted" or (path/"cleanup.json").exists():
                cleanup = get(path/"cleanup.json")
                limit = result["utc"] if result["status"] == "accepted" else booking["restored_utc"]
                need(cleanup["namespace"] == req["namespace"] == "run-rgs-a3-"+path.name
                     and cleanup["cleared"] is True and req["start_utc"] <= instant(cleanup["utc"]) <= limit,
                     "namespace cleanup identity or time")
                entry["cleanup_utc"] = cleanup["utc"]
            archives.append(entry)
            coverage = dict(**meta, result=result["status"], retry_of=req["retry_of"], **observed,
                            qualified=0, api=None, cri=None, api_and_cri=None, queries=None, query_errors=None)
            data["observation"].append(coverage)
            if raw is None:
                need(result["status"] == "excluded" and result.get("reason"), "undocumented exclusion")
                if phase == "pilot":
                    pilot_prior = path.name
                else:
                    primary_prior = path.name
                continue
            rows, by_uid, clocks = qualified(path, result, raw, created, booking)
            boot = booking["worker_boot"]
            need(clocks[0]["worker_first_ns"] > last_end.get(boot, -1), "overlapping worker measurements")
            last_end[boot] = clocks[-1]["worker_last_ns"]
            data["clocks"].extend({**meta, **c} for c in clocks)
            for row in rows:
                detail = by_uid[row["uid"]]
                for k in ("cid", "cgroup_id", "policy_uid", "decision_uid"):
                    identity = (boot, detail[k]) if k == "cgroup_id" else detail[k]
                    need(identity not in identities[k], "reused " + k)
                    identities[k].add(identity)
                measured = a3_analysis.measure(row)
                need(not measured["missing"] and measured["total_ns"] == measured["pre_ns"]+measured["residual_ns"],
                     "invalid decomposition")
                data["times"].append({**meta, **detail, **measured})
            coverage.update(qualified=len(rows), api=sum(d["api"] for d in by_uid.values()),
                            cri=sum(d["cri"] for d in by_uid.values()),
                            api_and_cri=sum(d["api"] and d["cri"] for d in by_uid.values()),
                            queries=sum(d["queries"] for d in by_uid.values()),
                            query_errors=sum(d["get_errors"] for d in by_uid.values()))
            need(sum(d["reads"] for d in by_uid.values()) == observed["log_attempts"], "read coverage")
            if phase == "pilot":
                pilots.append(path.name)
                pilot_prior = None
                if len(pilots) == 2 and calibration is not None:
                    need(result["utc"] <= instant(calibration["utc"]) <= booking["released"], "calibration time")
            else:
                primary_slot += 1
                primary_prior = None
                trials.extend(rows)
        if calibration is not None:
            need(len(pilots) == 2 and calibration["attempts"] == pilots, "session calibration identity")
    need(primary_slot == 16 and primary_prior is None and len(trials) == 305, "incomplete primary series")
    return bookings, archives, data, trials


def build(root, dest):
    root, dest = Path(root), Path(dest)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError(dest)
    history.replay()
    bookings, archives, data, trials = replay_all(root)
    primary = [r for r in data["times"] if r["phase"] == "primary"]
    clocks = [r for r in data["clocks"] if r["phase"] == "primary"]
    obs = [r for r in data["observation"] if r["phase"] == "primary" and r["result"] == "accepted"]
    need(len(obs) == 15 and len(primary) == 305 and len(clocks) == 45, "primary coverage")
    revised = history.replacement([dict(pod_uid=r["uid"], delta_pr_ns=r["total_ns"]) for r in primary])
    dest.mkdir(parents=True, exist_ok=False)
    analysis = a3_analysis.analyze(trials, dest)
    need(revised["total_valid"] == analysis["cooperative_n"] and
         sum(r["n_decomposed"] for r in analysis["levels"]) == len(primary), "analysis denominator")
    table(dest/"reservations.csv", bookings)
    table(dest/"archives.csv", archives)
    combined = [dict(source="v1.0.0", **r) for r in history.retained()]
    combined.extend(dict(source="A3-R1-20261219", experiment="A3", condition="a3-concurrency",
                         pod_uid=r["uid"], delta_pr_ns=r["total_ns"], attempt=r["attempt"],
                         concurrency=r["concurrency"], repetition=r["repetition"])
                    for r in primary)
    need(len(combined) == len({r["pod_uid"] for r in combined}) == revised["total_valid"],
         "cooperative UID inventory")
    table(dest/"cooperative.csv", combined)
    for name, rows in data.items():
        table(dest/(name+".csv"), rows)
    excluded = [r for r in archives if r["result"] == "excluded"]
    closing = dict(complete=True, missing=[], series=len(obs), measurements=len(primary),
                   decomposed=sum(r["total_ns"] == r["pre_ns"]+r["residual_ns"] for r in primary),
                   over_100ms=sum(r["total_ns"] > 100_000_000 for r in primary),
                   over_1s=sum(r["over_1s"] for r in primary),
                   archives=len(archives), excluded=len(excluded),
                   created_all=sum(r["created"] for r in archives),
                   created_excluded=sum(r["created"] for r in excluded),
                   pilot_measurements=len(data["times"])-len(primary),
                   log_attempts=sum(r["log_attempts"] for r in obs),
                   reads_after_first=sum(r["reads_after_first"] for r in obs),
                   api_logs=sum(r["api"] for r in obs), cri_logs=sum(r["cri"] for r in obs),
                   api_and_cri=sum(r["api_and_cri"] for r in obs),
                   clock_observations=sum(r["observed"] for r in clocks),
                   widest_anchor_ns=max(r["width_ns"] for r in clocks),
                   during=sum(r["during"] for r in clocks), reservations=len(bookings),
                   estimate_usd=sum(q["estimate_usd"] for q in bookings),
                   cooperative_n=analysis["cooperative_n"], cooperative=revised)
    (dest/"closure.json").write_bytes(json.dumps(closing, allow_nan=False, sort_keys=True, indent=2).encode()+b"\n")
    return closing


def release(root, dest):
    """Replay the enrolled study first, then report every superseded primary wave separately."""
    import supplement
    import sensitivity
    closing = build(root, dest)
    stats = supplement.build(root, dest)
    table(dest/"sensitivity.csv", list(sensitivity.results(dest)))
    return dict(**closing, superseded_primary=stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("dest", type=Path)
    args = parser.parse_args()
    print(json.dumps(release(args.root, args.dest), allow_nan=False, sort_keys=True))
