"""Reconcile E9 placement decisions, policy observations, UIDs and T receipts.

All measured endpoints here use pilot CLOCK_MONOTONIC. In the E9 build
enforcementReadyMonotonicNs uses the worker's CLOCK_MONOTONIC. The two
machines have separate time origins. See time_audit.py for causal bounds.
"""
import csv
import hashlib
import io
import json
import re
from bisect import bisect_right
from collections import Counter, defaultdict

from decisions import IMAGE, requests
from summary import NS, check, describe


COUNTS = (
    "initial_accepted", "report_revisions", "distinct_signed_reports", "missing_verdicts",
    "unbound_reports", "bad_signatures", "signature_verified_reports", "verified_reports",
    "positive_reports", "policy_mismatch_rows", "updates_attempted", "updates_accepted",
    "updates_in_window", "updates_observed", "updates_applied", "updates_applied_in_window",
    "updates_missed", "updates_not_observed", "updates_not_published", "unsigned_revisions",
)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def worker(node):
    return "runtimeguard-worker-" + node if node in ("a", "b") else node


def is_ready(status, kind, generation=None):
    return any(c.get("type") == kind and c.get("status") == "True"
               and (generation is None or c.get("observedGeneration") == generation)
               for c in status.get("conditions", []))


def pod_view(obj, node):
    meta, spec, state = obj["metadata"], obj["spec"], obj.get("status", {})
    containers = [c for c in state.get("containerStatuses", []) if c["name"] == "probe"]
    container = containers[0] if len(containers) == 1 else {}
    running = (state.get("phase") == "Running" and is_ready(state, "Ready")
               and container.get("ready") is True and "running" in container.get("state", {})
               and not meta.get("deletionTimestamp"))
    identity = (spec.get("nodeName") == node and spec.get("runtimeClassName") == "rgstartup"
                and any(c["name"] == "probe" and c["image"] == IMAGE for c in spec["containers"]))
    return dict(uid=meta["uid"], running=running, identity=identity, cid=container.get("containerID"),
                restarts=container.get("restartCount", 0))


def policy_view(obj, at, node, target, rules):
    """Keep compact generation evidence instead of retaining repeated 1000-rule lists."""
    meta, spec, state = obj["metadata"], obj["spec"], obj.get("status", {})
    binding, trace = spec.get("binding", {}), spec.get("derivation", {})
    version = binding.get("decisionVersion")
    if not version:
        return None  # pre-verification policy creation
    expected = requests(version, rules)
    programs = expected["exec_policy_request"]["allowed_exec_paths"]
    files = expected["file_policy_request"]["allowed_file_paths"]
    identity = f"{target['namespace']}/{target['name']}"
    generation = meta["generation"]
    verified = (
        spec.get("targetRef") == spec.get("placementDecisionRef") == target
        and binding.get("nodeIdentity") == node and binding.get("imageDigest") == IMAGE
        and binding.get("runtimeClass") == "rgstartup" and binding.get("decisionID") == identity
        and spec.get("enforcementMode") == "enforce"
        and spec.get("exec") == dict(defaultAction="deny", allowedPaths=programs)
        and spec.get("fileAccess") == dict(defaultAction="allow", allowedPathPrefixes=files)
        and spec.get("networkEgress") == dict(defaultAction="deny")
        and trace.get("policyHash") == digest({k: v for k, v in spec.items() if k != "derivation"}))
    groups = {str(c) for c in state.get("appliedCgroupIDs", [])}
    applied = (state.get("verificationStatus") == "Verified" and state.get("decision") == "active"
               and state.get("appliedNodeName") == node and state.get("evidenceMode") == "real"
               and state.get("appliedPolicyGeneration") == generation and bool(groups)
               and is_ready(state, "EnforcementReady", generation))
    return dict(generation=generation, version=version, uid=binding.get("podUID"),
                token=trace.get("tokenHash"), decision=trace.get("decisionHash"),
                policy=trace.get("policyHash"), verified=verified,
                at=at, applied=applied, groups=groups if applied else set(),
                revoked=state.get("decision") in ("revoked", "denied") or bool(meta.get("deletionTimestamp")))


def report_view(obj, at, node, target):
    spec, state = obj["spec"], obj.get("status", {})
    sig = state.get("signature", {})
    if not sig.get("signature"):
        return None
    identity = (spec.get("policyRef") == spec.get("targetRef") == target
                and spec.get("nodeName") == node
                and state.get("decisionID") == f"{target['namespace']}/{target['name']}"
                and state.get("evidenceMode") == "real")
    return dict(at=at, uid=state.get("podUID"), identity=identity,
                generation=state.get("policyGeneration"), decision=state.get("decisionHash"),
                policy=state.get("policyHash"), cgroup=str(state.get("cgroupID")),
                signature=sig["signature"], sequence=state.get("evidenceSequence"))


def verdict_view(row):
    verdict = row.get("result") or {}
    checks = [c["passed"] for c in verdict.get("checks", []) if c["name"] == "signature"]
    ok = (row["rc"] in (0, 1) and type(verdict.get("valid")) is bool
          and (row["rc"] == 0) == verdict["valid"] and len(checks) == 1)
    return dict(at=row["mono_ns"], evaluated=ok, signature=ok and checks == [True],
                valid=ok and verdict["valid"], compliant=ok and verdict.get("authorized_and_compliant") is True)


def read_pilot(folder, slot):
    schedule = None
    offsets = defaultdict(list)
    data = {n: dict(pods=[], policies=defaultdict(list), reports={}, verdicts={}, requests={}, unsigned=[])
            for n in slot["names"]}
    with (folder/"pilot.jsonl").open(encoding="utf-8-sig") as stream:
        for line, raw in enumerate(stream, 1):
            item = json.loads(raw)
            kind = item["kind"]
            if kind == "schedule":
                check(schedule is None, "more than one E9 schedule")
                schedule = item
                continue
            if kind == "offset":
                check(item["lo_ns"] <= item["hi_ns"], f"invalid offset at {line}")
                offsets[worker(item["node"])].append((item["mono_ns"], item["lo_ns"], item["hi_ns"]))
                continue
            if kind not in ("initial", "update", "verdict", "pod", "policy", "report", "created"):
                continue
            obj = item.get("obj")
            name = obj["metadata"]["name"] if obj else item["name"]
            if name not in data:
                continue
            node, info = worker(slot["names"][name]), data[name]
            target = dict(name=name, namespace=slot["namespace"])
            at = item["mono_ns"]
            if kind in ("pod", "policy") and obj["metadata"]["namespace"] != target["namespace"]:
                continue
            if kind == "created":
                check("created" not in info, f"duplicate creation at line {line}")
                info["created"] = item
            elif kind in ("initial", "update"):
                version = item["version"]
                check(version not in info["requests"] and (version == 1) == (kind == "initial")
                      and item["begin_ns"] <= at and re.fullmatch("[0-9a-f]{64}", item["token_sha256"]),
                      f"invalid or duplicate decision at line {line}")
                info["requests"][version] = item
            elif kind == "pod":
                state = pod_view(obj, node)
                state["identity"] = state["identity"] and item.get("event") != "DELETED"
                info["pods"].append((at, state))
            elif kind == "policy":
                view = policy_view(obj, at, node, target, int(slot["rules"]))
                if view:
                    info["policies"][view["generation"]].append(view)
            elif kind == "report":
                if item.get("event") == "DELETED":
                    continue
                rv = str(obj["metadata"]["resourceVersion"])
                view = report_view(obj, at, node, target)
                if view:
                    previous = info["reports"].setdefault(rv, view)
                    check(previous["signature"] == view["signature"], "conflicting report revision")
                    previous["at"] = min(previous["at"], at)
                else:
                    info["unsigned"].append(at)
            elif kind == "verdict":
                rv = str(item["rv"])
                check(rv not in info["verdicts"], f"duplicate appraisal at line {line}")
                info["verdicts"][rv] = verdict_view(item)
    check(schedule is not None, "missing E9 schedule")
    for anchors in offsets.values():
        anchors.sort()
    return schedule, offsets, data


def offset_context(anchors, at):
    """Adjacent observations only, without an unmeasured clock rate assumption."""
    idx = bisect_right(anchors, (at, float("inf")))
    if not idx or idx == len(anchors):
        return dict(offset_bracketed=0)
    left, right = anchors[idx-1:idx+1]
    return dict(offset_bracketed=1, before_ns=left[0], before_lo_ns=left[1], before_hi_ns=left[2],
                after_ns=right[0], after_lo_ns=right[1], after_hi_ns=right[2])


def summarize_pod(name, node, info, start, end, anchors, generator_active, events, samples):
    pods = sorted(info["pods"], key=lambda pair: pair[0])
    check(pods and pods[0][0] <= start, f"{name}: no initial Pod observation")
    uid = pods[0][1]["uid"]
    if "created" in info:
        check(uid == info["created"]["uid"], f"{name}: created UID differs from watch")
    before = [p for at,p in pods if at <= start]
    window = before[-1:] + [p for at,p in pods if start < at < end]
    ready = all(p["running"] for p in window)
    restarts = max(p["restarts"] for p in window)
    stable = (all(p["uid"] == uid and p["identity"] and p["cid"] for p in window)
              and len({p["cid"] for p in window}) == 1 and restarts == 0)
    counters = Counter(dict.fromkeys(COUNTS, 0))
    counters["unsigned_revisions"] = sum(start <= at < end for at in info["unsigned"])
    requests_by_version = info["requests"]
    check(1 in requests_by_version, f"{name}: missing initial decision request")
    applied, known, invalidations = {}, {}, []
    seen = set()
    for gen, views in info["policies"].items():
        for p in views:
            version = p["version"]
            req = requests_by_version.get(version)
            if not (req and p["uid"] == uid and p["verified"] and p["token"]
                    and p["token"] == req.get("token_hash", p["token"])):
                counters["policy_mismatch_rows"] += 1
                continue
            seen.add(version)
            if p["revoked"]:
                invalidations.append(p["at"])
            if p["applied"]:
                known.setdefault(gen, p)
                known[gen]["groups"].update(p["groups"])
                applied[version] = min(applied.get(version, p["at"]), p["at"])
    activated = applied.get(1, end) <= start and not any(start <= t < end for t in invalidations)
    active = bool(generator_active and ready and stable and activated)
    identity = dict(name=name, uid=uid, node=node)
    first_receipt = {}
    counted = set()
    receipts = []
    for rv, report in sorted(info["reports"].items(), key=lambda pair: pair[1]["at"]):
        at = report["at"]
        p = known.get(report["generation"])
        version = p["version"] if p else None
        verdict = info["verdicts"].get(rv)
        evaluated = bool(verdict and verdict["evaluated"])
        bound = bool(p and report["identity"] and report["uid"] == uid and
                     report["policy"] == p["policy"] and report["decision"] == p["decision"]
                     and report["cgroup"] in p["groups"])
        signed = bool(evaluated and verdict["signature"] and bound)
        valid = bool(signed and verdict["valid"])
        compliant = bool(valid and verdict["compliant"])
        in_window = start <= at < end
        if in_window:
            counters["report_revisions"] += 1
            counters["missing_verdicts"] += int(not evaluated)
            counters["unbound_reports"] += int(not bound)
            counters["bad_signatures"] += int(evaluated and not verdict["signature"])
            counters["signature_verified_reports"] += int(signed)
            counters["verified_reports"] += int(valid)
            counters["positive_reports"] += int(compliant)
            if evaluated:
                check(verdict["at"] >= at, "verdict before pilot receipt")
                samples["appraisal_ms"].append((verdict["at"]-at)/1e6)
            if signed:
                if report["signature"] not in counted:
                    receipts.append(at)
                counted.add(report["signature"])
        if signed:
            first_receipt.setdefault(version, at)
        issue = requests_by_version[version]["begin_ns"] if version is not None else None
        events.append(dict(**identity, event="report", at_ns=at, in_window=int(in_window),
                           version=version, generation=report["generation"], rv=rv,
                           sequence=report["sequence"], bound=int(bound), signature_verified=int(signed),
                           evaluated=int(evaluated), valid=int(valid), positive=int(compliant),
                           verdict_ns=verdict["at"] if verdict else None,
                           request_ns=issue, publication_low_ns=0 if signed else None,
                           publication_high_ns=(at-issue) if signed else None,
                           **offset_context(anchors, at)))
    for left, right in zip(receipts, receipts[1:]):
        samples["signed_receipt_gap_ms"].append((right-left)/1e6)
    counters["distinct_signed_reports"] = len(counted)
    for version, req in sorted(requests_by_version.items()):
        begin, ack = req["begin_ns"], req["mono_ns"]
        accepted = 200 <= req["status"] < 300
        at, received = applied.get(version), first_receipt.get(version)
        in_window = start <= begin < end
        is_update = version != 1
        if is_update:
            counters["updates_attempted"] += 1
            counters["updates_accepted"] += int(accepted)
            counters["updates_in_window"] += int(in_window)
            counters["updates_observed"] += int(accepted and version in seen)
            counters["updates_applied"] += int(accepted and at is not None)
            counters["updates_applied_in_window"] += int(accepted and in_window and at is not None and start <= at < end)
            counters["updates_missed"] += int(accepted and at is None)
            counters["updates_not_observed"] += int(accepted and version not in seen)
            counters["updates_not_published"] += int(accepted and received is None)
        else:
            counters["initial_accepted"] += int(accepted)
        label = "update" if is_update else "initial"
        samples[label+"_request_ms"].append((ack-begin)/1e6)
        event = dict(**identity, event=label, at_ns=begin, in_window=int(in_window), version=version,
                     status=req["status"], ack_ns=ack, policy_observed=int(version in seen),
                     active_receipt_ns=at, first_signed_receipt_ns=received, **offset_context(anchors, begin))
        for kind, stop in (("activation", at), ("publication", received)):
            if stop is not None:
                check(stop >= begin, f"{name}: {kind} precedes request")
                # Remote effect has occurred by receipt. API reply is not a
                # lower bound on effect time, since a watch can arrive sooner.
                event[kind+"_low_ns"] = 0
                event[kind+"_high_ns"] = stop - begin
                samples[label+"_"+kind+"_receipt_ms"].append((stop - begin)/1e6)
        events.append(event)
    return dict(**identity, container_id=before[-1]["cid"], ready=int(ready), stable=int(stable), restarts=restarts,
                first_signed_receipt_ns=receipts[0] if receipts else None,
                last_signed_receipt_ns=receipts[-1] if receipts else None,
                policy_at_start=int(activated), successful_each_second=int(generator_active),
                active=int(active), signed=int(active and bool(counted)),
                valid=int(active and counters["verified_reports"] > 0),
                compliant=int(active and counters["positive_reports"] > 0)), counters


def save_table(path, rows):
    columns = list(dict.fromkeys(k for row in rows for k in row))
    data = io.StringIO(newline="")
    writer = csv.DictWriter(data, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    content = data.getvalue().encode()
    if path.exists():
        check(path.read_bytes() == content, f"refusing to overwrite {path}")
    else:
        with path.open("xb") as stream:
            stream.write(content)


def assess(folder, active_names):
    """Return metrics and the active names with a matching verified signature."""
    slot = json.loads((folder/"slot.json").read_bytes())
    schedule, offsets, data = read_pilot(folder, slot)
    start, duration = schedule["start_ns"], schedule["duration_s"]
    end = start + duration*NS
    check(duration == int(slot["duration_s"]) > 0 and float(schedule["updates"]) == float(slot["updates"]),
          "schedule does not match the slot")
    check(len(data) == int(slot["pods"]) > 0 and set(active_names) <= data.keys(), "incomplete Pod plan")
    events, uids, totals, samples = [], [], Counter(), defaultdict(list)
    for name in sorted(data):
        node = worker(slot["names"][name])
        row, counts = summarize_pod(name, node, data[name], start, end, offsets[node],
                                    name in active_names, events, samples)
        totals.update(counts)
        uids.append({**row, **counts})
    check(len({u["uid"] for u in uids}) == len(data), "duplicate Pod UID")
    save_table(folder/"uid.csv", uids)
    save_table(folder/"events.csv", events)
    metrics = {k: totals[k] for k in COUNTS}
    for field in ("ready", "stable", "active", "signed", "valid", "compliant"):
        metrics[field+"_pods"] = sum(row[field] for row in uids)
    metrics["updates_expected"] = round(float(schedule["updates"])*duration)
    metrics["updates_not_submitted"] = metrics["updates_expected"]-metrics["updates_attempted"]
    check(metrics["updates_not_submitted"] >= 0, "more updates than scheduled")
    metrics["applied_updates_s"] = metrics["updates_applied_in_window"]/duration
    metrics["submitted_updates_s"] = metrics["updates_in_window"]/duration
    metrics["offset_samples"] = sum(map(len, offsets.values()))
    metrics["unbracketed_window_events"] = sum(not r["offset_bracketed"] for r in events if r["in_window"])
    for label, values in samples.items():
        metrics[label+"_n"] = len(values)
        metrics.update(describe(label, values))
    return metrics, {r["name"] for r in uids if r["signed"]}
