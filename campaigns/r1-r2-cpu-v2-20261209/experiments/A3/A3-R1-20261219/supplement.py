"""Descriptive inventory of superseded primary A3 waves, outside the main estimates.

Each row describes a created Pod. The launcher record and the later policy
snapshot are separate observations. A final readiness timestamp never replaces
the one in the release log. Empty derived cells signify unavailable evidence.
"""
import base64
import csv
import json
from pathlib import Path
import tempfile

from verify import digest, get, need, read_tar


def same(*values):
    return values[0] not in (None, "") and all(x == values[0] for x in values)


def logs(records, lines):
    """Keep distinct JSON payloads from each channel, including disagreements."""
    api, cri = set(), set()
    invalid = 0

    def add(source, data):
        nonlocal invalid
        try:
            if not isinstance(json.loads(data), dict):
                raise ValueError
            source.add(data)
        except (ValueError, UnicodeError):
            invalid += 1

    for r in records:
        if r["kind"] == "log" and r["status"] == 200:
            try:
                payload = base64.b64decode(r["bytes_b64"], validate=True).decode()
            except ValueError:
                invalid += 1
                continue
            for line in payload.splitlines():
                if line.startswith("{"):
                    add(api, line)
    for line in lines:
        header = line.split(" ", 3)
        if len(header) == 4 and header[1:3] == ["stdout", "F"] and header[3].startswith("{"):
            add(cri, header[3])
    all_records = api | cri
    raw = next(iter(all_records)) if len(all_records) == 1 else ""
    status = ("conflict" if len(all_records) > 1 else "matching" if api and cri else
              "api_only" if api else "cri_only" if cri else "unavailable")
    return json.loads(raw or "{}"), dict(api=bool(api), cri=bool(cri), log_status=status,
        api_cri_match=status == "matching", api_reads=len(records), invalid_logs=invalid, rec=raw,
        conflicting_payloads=json.dumps(sorted(all_records)) if status == "conflict" else "")


def row(result, plan, created, policy, pod, finish, records):
    name, uid = created["name"], created["uid"]
    init = [c for c in pod.get("status", {}).get("initContainerStatuses") or [] if c["name"] == "launcher"]
    cid = init[0].get("containerID", "").removeprefix("containerd://") if len(init) == 1 else ""
    owned = finish.get("owned", {})
    if not cid:
        candidates = [k for k, v in owned.items() if v["uid"] == uid and v["pod"] == name]
        cid = candidates[0] if len(candidates) == 1 else ""
    rec, channel = logs(records, finish.get("logs", {}).get(cid, []))
    pod_meta = pod.get("metadata", {})
    meta, spec, state = (policy.get(k, {}) for k in ("metadata", "spec", "status"))
    binding = spec.get("binding", {})
    condition = [c for c in state.get("conditions", []) if c["type"] == "EnforcementReady"]
    condition = condition[0] if len(condition) == 1 else {}
    p = rec.get("enforcement_ready_monotonic_ns")
    s = rec.get("checks_ns")
    t = rec.get("gate_released_monotonic_ns")
    later = state.get("enforcementReadyMonotonicNs")
    valid_clock = rec.get("clock") == "CLOCK_MONOTONIC_RAW" and same(
        rec.get("worker_boot", "").strip(), finish.get("boot"))
    endpoints = valid_clock and all(type(x) is int and x > 0 for x in (p, t)) and p <= t
    complete = endpoints and type(s) is int and 0 < s <= t
    total = t - p if endpoints else None
    pre = max(0, s - p) if complete else None
    residual = t - max(p, s) if complete else None
    need(not complete or total == pre + residual, "superseded decomposition")
    pod_match = same(uid, rec.get("pod_uid"), pod_meta.get("uid"), owned.get(cid, {}).get("uid"))
    policy_match = (same(rec.get("policy_uid"), meta.get("uid"))
                    and same(name, rec.get("policy_name"), meta.get("name"))
                    and same(plan["namespace"], rec.get("policy_namespace"), meta.get("namespace")))
    binding_match = same(uid, rec.get("binding_uid"), binding.get("podUID"))
    generation_match = same(rec.get("policy_generation"), rec.get("applied_policy_generation"),
                            rec.get("condition_generation"), meta.get("generation"),
                            state.get("observedGeneration"), state.get("appliedPolicyGeneration"),
                            condition.get("observedGeneration"))
    return dict(slot=result["slot"], repetition=result["repetition"], concurrency=result["concurrency"],
                attempt=result["id"], status="excluded", included_in_primary=False,
                exclusion_reason=result.get("reason"), name=name, uid=uid, cid=cid,
                log_pod_uid=rec.get("pod_uid"), final_pod_uid=pod_meta.get("uid"),
                log_policy_uid=rec.get("policy_uid"), final_policy_uid=meta.get("uid"),
                log_policy_rv=rec.get("policy_rv"), final_policy_rv=meta.get("resourceVersion"),
                log_binding_uid=rec.get("binding_uid"), final_binding_uid=binding.get("podUID"),
                log_generation=rec.get("policy_generation"), final_generation=meta.get("generation"),
                log_applied_generation=rec.get("applied_policy_generation"),
                final_applied_generation=state.get("appliedPolicyGeneration"),
                log_condition_generation=rec.get("condition_generation"),
                final_condition_generation=condition.get("observedGeneration"),
                final_observed_generation=state.get("observedGeneration"),
                final_verified=state.get("verificationStatus"), final_ready=condition.get("status"),
                clock_valid=valid_clock, tp_ns=p, ts_ns=s, tr_ns=t, total_ns=total, pre_ns=pre,
                residual_ns=residual, final_tp_ns=later, readiness_match=same(p, later),
                pod_match=pod_match, policy_match=policy_match, binding_match=binding_match,
                identity_match=pod_match and policy_match and binding_match,
                generation_match=generation_match, **channel)


def replay(path, result):
    manifest = get(path / "manifest.json")
    archive = path / "raw.tar.gz"
    need(digest(archive) == manifest["sha256"], "superseded archive digest")
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        read_tar(archive, folder, manifest["members"])
        plan = get(folder / "plan.json")
        need(plan == get(path / "plan.json") and plan["id"] == path.name and
             all(plan[k] == result[k] for k in ("phase", "slot", "id", "repetition", "concurrency")),
             "superseded plan mismatch")
        finish = get(folder / "finish.json") if (folder / "finish.json").exists() else {}
        journal = folder / "pilot.jsonl"
        events = [json.loads(x) for x in journal.read_bytes().splitlines()] if journal.exists() else []
    created = [x for x in events if x["kind"] == "created"]
    need(len(created) == result["created"] == len({x["uid"] for x in created})
         == len({x["name"] for x in created}), "superseded Pod coverage")
    for item in sorted(created, key=lambda x: x["name"]):
        name = item["name"]
        need(name in plan["names"], "unexpected superseded Pod")
        policies = [x for x in events if x["kind"] == "policies" and x["metadata"]["name"] == name]
        pods = [p for x in events if x["kind"] == "final" for p in x["pods"] if p["metadata"]["name"] == name]
        records = [x for x in events if x["kind"] in ("log", "log_error") and x["name"] == name]
        yield row(result, plan, item, policies[0] if len(policies) == 1 else {},
                  pods[0] if len(pods) == 1 else {}, finish, records)


def build(root, dest):
    """Write all excluded primary attempts to a separate CSV, without pooling."""
    rows, attempts = [], 0
    for file in sorted(Path(root).glob("sessions/*/attempts/*/result.json")):
        result = get(file)
        if result["phase"] == "primary" and result["status"] == "excluded":
            rows.extend(replay(file.parent, result))
            attempts += 1
    rows.sort(key=lambda r: (r["slot"], r["attempt"], r["name"]))
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else ["slot", "attempt", "name", "uid", "status", "included_in_primary"]
    with (dest / "superseded.csv").open("x", encoding="utf-8", newline="") as out:
        writer = csv.DictWriter(out, fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return dict(attempts=attempts, pods=len(rows),
                api_cri_match=sum(r["api_cri_match"] for r in rows),
                identity_match=sum(r["identity_match"] for r in rows),
                generation_match=sum(r["generation_match"] for r in rows),
                readiness_match=sum(r["readiness_match"] for r in rows),
                decomposed=sum(r["residual_ns"] is not None for r in rows))
