"""Independent, read-only replay of LEGACY creation and convergence observations."""
from collections import defaultdict
import json
from pathlib import Path
from statistics import mean, median
import sys

import activation
from plan import validation_rows

NS = 10**9
PERIOD = NS // 2
NODE = "runtimeguard-worker-a"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def load(raw):
    return json.loads(raw, object_pairs_hook=unique)


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def ns(value):
    require(type(value) is int and value >= 0, "timestamp or count")
    return value


def single(rows, label):
    require(len(rows) == 1, "missing or repeated " + label)
    return rows[0]


def validate(slot, before):
    ref = single([r for r in validation_rows() if r["slot"] == slot["slot"]], "plan entry")
    require(type(slot["pilot"]) is bool and slot["attempt"] and slot["namespace"], "trial identity")
    if slot["pilot"] and slot["pods"] == 4:
        ref.update(pods=4, concurrency=4, converge_timeout_s=90)
    for k in ("series", "pods", "concurrency", "converge_timeout_s", "post_wait_s", "cpu_online",
              "user_cpus", "user_mask", "max_pods", "mode", "command"):
        require(same(slot[k], ref[k]), "plan mismatch " + k)
    require(len(slot["names"]) == slot["pods"] and set(slot["names"].values()) == {NODE},
            "assignment roster")
    require(before["previous_absent"] is True and ns(before["system_pods"]) + ns(before["other_pods"]) <= 110,
            "prior occupancy")


def submission(slot, name, boot, records, start, submitted):
    create = single(records["created"] + records["create_failed"], "create receipt " + name)
    requested, received = ns(create["begin_ns"]), ns(create["mono_ns"])
    require(start <= requested <= received <= submitted, "create bounds")
    uid = create.get("uid")
    row = dict(name=name, uid=uid, attempt=slot["attempt"], pilot_boot_id=boot, request_ns=requested,
               assigned_ns=None, running_ns=None, ready_ns=None, decision_ns=None, active_ns=None,
               assignment_timeout_ns=None, policy_uid_target=None, policy_decision=None,
               enforcement_ready_at=None, outcome="create_failed")
    probes = records["assignment_check"]
    timeout = records["assignment_timeout"]
    requests = records["initial"] + records["decision_failed"]
    if create["kind"] == "create_failed":
        require(not (uid or probes or timeout or requests) and 400 <= create["status"] < 500,
                "failed creation")
        return row
    require(isinstance(uid, str) and uid and 0 < len(probes) <= 120, "missing placement checks")
    for i, probe in enumerate(probes, 1):
        begin, at = ns(probe["begin_ns"]), ns(probe["mono_ns"])
        require(received <= begin <= at <= submitted and probe["uid"] == uid
                and probe["check"] == i and (not probe["node"] or i == len(probes)),
                "assignment sequence")
        received = at + NS // 4
    if not probes[-1]["node"]:
        stop = single(timeout, "assignment timeout")
        require(not requests and len(probes) == 120 and stop["uid"] == uid
                and received <= ns(stop["mono_ns"]) <= submitted, "assignment timeout")
        row.update(assignment_timeout_ns=stop["mono_ns"], outcome="assignment_timeout")
        return row
    require(not timeout and probes[-1]["node"] == NODE, "assignment identity")
    request = single(requests, "decision receipt " + name)
    begin, at = ns(request["begin_ns"]), ns(request["mono_ns"])
    require(probes[-1]["mono_ns"] <= begin <= at <= submitted and request["version"] == 1,
            "decision order")
    if request["kind"] == "initial":
        require(200 <= request["status"] < 300 and begin <= ns(request["created_ns"]) <= at, "decision status")
        row.update(decision_ns=begin, outcome="convergence_timeout")
    else:
        require(400 <= request["status"] < 500, "decision failure status")
        row.update(outcome="decision_failed")
    return row


def replay_polls(polls, rows, origin, end):
    require(len(polls) % 2 == 0, "partial polling cycle")
    last_tick, previous = origin, origin
    for i, poll in enumerate(polls):
        resource = "policy" if i % 2 else "pod"
        tick, begin, at = map(ns, (poll["tick_ns"], poll["begin_ns"], poll["mono_ns"]))
        require(poll["resource"] == resource and (tick-origin) % PERIOD == 0
                and previous <= begin <= at and tick <= begin, "poll sequence")
        if resource == "pod":
            require(tick >= last_tick + PERIOD, "repeated tick")
            last_tick = tick
        else:
            require(tick == last_tick, "unpaired polling tick")
        previous = at
        if at > end:
            continue
        for name, info in poll["records"].items():
            require(name in rows, "unexpected poll name")
            row = rows[name]
            require(row["uid"] and at >= row["request_ns"], "poll without a creation")
            if resource == "pod":
                require(info["uid"] == row["uid"] and (not info["node"] or info["node"] == NODE)
                        and type(info["running"]) is type(info["ready"]) is bool, "Pod poll scope")
                for key, source in (("assigned_ns", "node"), ("running_ns", "running"), ("ready_ns", "ready")):
                    if row[key] is None and info[source]:
                        row[key] = at
            elif info["decision"] == "active" and info["enforcement_ready_at"]:
                require(info["uid"] == row["uid"] and info["mode"] == "audit"
                        and row["decision_ns"] is not None and row["decision_ns"] <= at, "policy scope")
                if row["active_ns"] is None:
                    row.update(active_ns=at, policy_uid_target=info["uid"], policy_decision="active",
                               enforcement_ready_at=info["enforcement_ready_at"], outcome="active")


def summarize(run):
    """Same result schema for E4 and pilots, without changing their actual identities."""
    details = []
    for row in run["rows"]:
        stop, assigned = row["assignment_timeout_ns"], row["assigned_ns"]
        late = stop is not None and assigned is not None and assigned > stop
        elapsed = {}
        for stage in activation.STAGES:
            stamp = row[stage + "_ns"]
            elapsed[stage + "_ms"] = (stamp - row["request_ns"]) / 1e6 if stamp is not None else None
        details.append(dict(name=row["name"], uid=row["uid"], outcome=row["outcome"],
                            assignment_seen_after_timeout=late, **elapsed))
    delays = [r["active_ms"] for r in details if r["active_ms"] is not None]
    return dict(slot=run["slot"], attempt=run["attempt"], requested=run["pods"],
                created=sum(r["uid"] is not None for r in details),
                available_before=110-run["system_pods"]-run["other_pods"],
                **{k: sum(r[k + "_ms"] is not None for r in details) for k in activation.STAGES},
                **{k: sum(r["outcome"] == k for r in details) for k in
                   ("create_failed", "assignment_timeout", "decision_failed", "convergence_timeout")},
                assignment_seen_after_timeout=sum(r["assignment_seen_after_timeout"] for r in details),
                activation_mean_ms=mean(delays) if delays else None,
                activation_median_ms=median(delays) if delays else None, details=details)


def reconcile(slot, before, journal):
    validate(slot, before)
    events = defaultdict(list)
    by_name = {name: defaultdict(list) for name in slot["names"]}
    for event in journal:
        kind = event["kind"]
        require(kind != "pilot_error", "interrupted collection")
        if kind in ("created", "create_failed", "assignment_check", "assignment_timeout", "initial", "decision_failed"):
            require(event["name"] in by_name and not events["submitted"], "unexpected submission")
            by_name[event["name"]][kind].append(event)
        elif kind in ("origin", "submitted", "pilot", "poll", "freeze", "closed", "followup"):
            require(not events["closed"], "pilot event after closure")
            events[kind].append(event)
    pilot, origin, submitted, freeze, closed = (
        single(events[key], key) for key in ("pilot", "origin", "submitted", "freeze", "closed"))
    boot = pilot["boot"]
    require(boot and boot == freeze["pilot_boot_id"] and
            pilot["clock"] == freeze["clock"] == "CLOCK_MONOTONIC" and
            all(pilot[k] == slot[k] == freeze[k] for k in ("slot", "attempt")), "pilot identity")
    require(origin["poll_ns"] == PERIOD and origin["concurrency"] == slot["pods"] == closed["rows"]
            and closed["polls"] == len(events["poll"]), "journal completeness")
    start, sent, end = ns(origin["mono_ns"]), ns(submitted["mono_ns"]), ns(freeze["freeze_ns"])
    deadline = min(sent, start + 30*NS) + slot["converge_timeout_s"] * NS
    require(submitted["deadline_ns"] == deadline and ns(pilot["mono_ns"]) <= start <= sent <= end <= deadline
            and end <= ns(freeze["mono_ns"]) <= ns(closed["mono_ns"]), "deadline")
    if slot["post_wait_s"]:
        followup = single(events["followup"], "worker follow-up")
        require(followup["freeze_ns"] == end and followup["post_wait_s"] == 40
                and end + 40*NS <= ns(followup["mono_ns"]) <= closed["mono_ns"], "follow-up duration")
    rows = {name: submission(slot, name, boot, by_name[name], start, sent) for name in slot["names"]}
    uids = [r["uid"] for r in rows.values() if r["uid"] is not None]
    require(len(set(uids)) == len(uids), "duplicate Pod UID")
    replay_polls(events["poll"], rows, start, end)
    require(end == deadline or all(r["outcome"] != "convergence_timeout" for r in rows.values()),
            "early convergence timeout")
    require(len(freeze["rows"]) == len(rows) and
            same(rows, {r["name"]: r for r in freeze["rows"]}), "freeze differs from independent replay")
    run = dict(slot, pilot_boot_id=boot, clock=pilot["clock"], freeze_ns=end, stream_complete=True,
               previous_absent=before["previous_absent"], system_pods=before["system_pods"],
               other_pods=before["other_pods"], rows=list(rows.values()))
    result = summarize(run)
    if slot["series"] == "E1" and slot["pods"] != 4:
        require(same(result, activation.summarize(run)), "activation summary mismatch")
    return result


def audit(folder):
    folder = Path(folder)
    slot = load((folder / "slot.json").read_bytes())
    before = load((folder / "api-before.json").read_bytes())
    with (folder / "pilot.jsonl").open("rb") as stream:
        return reconcile(slot, before, (load(line) for line in stream))


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2, allow_nan=False))
