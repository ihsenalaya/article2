"""Read the public LEGACY policy watch without changing the registered activation endpoint.

Times are receipt times on the pilot monotonic clock. For an unbound rejection,
the requested Pod name and trial identify the timeline, without asserting a
verified UID binding. Raw condition messages, annotations and hashes of private
payloads are never copied. CSV compound fields are compact JSON strings.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re


def check(ok, label):
    if not ok:
        raise ValueError(label)


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def identifier(token):
    check(isinstance(token, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}", token),
          "unexpected identifier")
    return token


def selected_condition(c):
    condition = {k: identifier(c[k]) for k in ("type", "status", "reason") if c.get(k)}
    if "observedGeneration" in c:
        condition["observedGeneration"] = int(c["observedGeneration"])
    text = c.get("message", "").lower()
    if "operation cannot be fulfilled" in text and "object has been modified" in text:
        condition["diagnostic"] = ("decision_ledger_configmap_update_conflict"
                                   if "decision ledger" in text and "configmaps" in text
                                   else "object_update_conflict")
    elif "too long" in text and "configmap" in text:
        condition["diagnostic"] = "configmap_size_limit"
    return condition


def policy_state(obj, event, namespace, name, uid):
    meta, spec = obj["metadata"], obj["spec"]
    target = spec["targetRef"]
    check(meta["namespace"] == namespace and target["namespace"] == namespace
          and target["name"] == name, "wrong target")
    status = obj.get("status", {})
    bound_uid = spec.get("binding", {}).get("podUID")
    check(not bound_uid or bound_uid == uid, "wrong policy UID")
    conditions = sorted((selected_condition(c) for c in status.get("conditions", [])), key=lambda c: c["type"])
    denied = [c.get("reason", "VerifiedFalse") for c in conditions
              if c["type"] == "Verified" and c["status"] == "False"]
    decision = status.get("decision")
    verification = status.get("verificationStatus")
    if not denied and (decision in ("rejected", "denied", "revoked") or verification == "Rejected"):
        denied.append(decision or "Rejected")
    return dict(generation=int(meta["generation"]), deleted=event == "DELETED", uid_bound=bool(bound_uid),
                decision=identifier(decision) if decision else None,
                verification=identifier(verification) if verification else None,
                ready_mark=bool(status.get("enforcementReadyAt")),
                applied_generation=status.get("appliedPolicyGeneration"),
                applied_cgroups=len(status["appliedCgroupIDs"]) if "appliedCgroupIDs" in status else None,
                conditions=conditions,
                rejection_reasons=denied)


def compact_history(revisions):
    changes, previous = [], None
    for rv, (line, stamp, state) in revisions.items():
        if state != previous:
            changes.append(dict(line=line, mono_ns=stamp, rv=rv, **state))
            previous = state
    return changes


def read_history(journal, slot, people):
    singleton, policies, reports, verdicts = {}, defaultdict(dict), defaultdict(dict), {}
    snapshots = set()
    for line, row in enumerate(journal, 1):
        kind = row["kind"]
        if kind in ("pilot", "freeze", "snapshot", "closed"):
            check(kind not in singleton, "duplicate " + kind)
            singleton[kind] = row
        elif kind in ("policy", "report", "report_snapshot"):
            obj = row["obj"]
            meta = obj["metadata"]
            name, rv = meta["name"], identifier(str(meta["resourceVersion"]))
            check(name in people, "unknown watch name")
            at = row["mono_ns"]
            if kind == "policy":
                state = policy_state(obj, row["event"], slot["namespace"], name, people[name]["uid"])
                old = policies[name].setdefault(rv, (line, at, state))
                check(old[2] == state, "conflicting policy revision")
            else:
                status = obj.get("status", {})
                if not status.get("signature", {}).get("signature"):
                    check(not status.get("evidenceSequence"), "missing signature")
                    continue
                if kind == "report_snapshot":
                    snapshots.add((name, rv))
                    continue
                check(row["event"] != "DELETED", "signed deletion")
                info = (status.get("podUID") == people[name]["uid"], status.get("policyGeneration"))
                old = reports[name].setdefault(rv, (line, at, info))
                check(old[2] == info, "conflicting report revision")
        elif kind == "verdict":
            key = row["name"], str(row["rv"])
            check(key not in verdicts, "duplicate verdict")
            verdicts[key] = (line, row)
        elif kind in ("pilot_error", "unmatched"):
            raise ValueError("unclosed report observation")
    check(set(singleton) == {"pilot", "freeze", "snapshot", "closed"}, "incomplete observation")
    check(set(verdicts) == {(name, rv) for name, revisions in reports.items() for rv in revisions}
          and len(verdicts) == singleton["closed"]["verdicts"], "verdict coverage")
    check(snapshots <= set(verdicts) and singleton["snapshot"]["signed"] == len(snapshots),
          "snapshot coverage")
    return singleton, policies, reports, verdicts


def report_history(name, reports, verdicts, revisions, close):
    history, checks = [], Counter()
    for rv, (line, received, (uid_match, generation)) in reports.items():
        verdict_line, row = verdicts[name, rv]
        policy_rv = str(row["policy_rv"])
        check(policy_rv in revisions and revisions[policy_rv][0] < verdict_line and line < verdict_line,
              "unknown policy revision")
        check(received == row["received"] <= row["begin_ns"] <= row["mono_ns"] <= close, "appraisal order")
        result = row["result"]
        flags = {identifier(r["name"]): r["passed"] for r in result["checks"]}
        check(len(flags) == len(result["checks"]) and "signature" in flags and
              all(type(b) is bool for b in flags.values()), "verifier checks")
        valid = result["valid"]
        check(valid is all(flags.values()) and type(result["authorized_and_compliant"]) is bool and
              row["rc"] == int(not valid), "verdict result")
        state = revisions[policy_rv][2]
        check(not valid or (uid_match and state["uid_bound"]), "valid unbound report")
        failed = sorted(k for k, v in flags.items() if not v)
        checks.update(failed)
        history.append(dict(rv=rv, line=line, received_ns=received, generation=generation, uid_matches=uid_match,
                            policy_rv=policy_rv, policy_bound=state["uid_bound"],
                            verdict_line=verdict_line, verdict_ns=row["mono_ns"],
                            signature_verified=flags["signature"], valid=valid, rejected_by=failed,
                            authorized_and_compliant=result["authorized_and_compliant"]))
    return history, checks


def first(events, test):
    return next((e["mono_ns"] for e in events if test(e)), None)


def summarize(slot, metrics, journal):
    details = metrics["details"]
    people = {r["name"]: r for r in details}
    check(len(people) == len(details) == metrics["requested"] == slot["pods"]
          and people.keys() == slot["names"].keys(), "requested roster")
    stamps, policies, reports, verdicts = read_history(journal, slot, people)
    pilot, freeze = stamps["pilot"], stamps["freeze"]
    check(all(slot[k] == metrics[k] == pilot[k] == freeze[k] for k in ("slot", "attempt"))
          and pilot["boot"] == freeze["pilot_boot_id"] and pilot["clock"] == "CLOCK_MONOTONIC",
          "trial identity")
    frozen = {r["name"]: r for r in freeze["rows"]}
    check(frozen.keys() == people.keys() and len(frozen) == len(freeze["rows"]), "freeze roster")
    cutoff = freeze["freeze_ns"]
    snapshot, close = stamps["snapshot"]["received_ns"], stamps["closed"]["mono_ns"]
    last_report = max((x[1] for by_name in reports.values() for x in by_name.values()), default=0)
    last_policy = max((x[1] for by_name in policies.values() for x in by_name.values()), default=0)
    end = max(snapshot, last_report, last_policy)
    check(pilot["mono_ns"] <= cutoff <= snapshot <= end <= close, "observation bounds")
    output = []
    for name in slot["names"]:
        person, record = people[name], frozen[name]
        check(all(person[k] == record[k] for k in ("uid", "outcome"))
              and (person["outcome"] == "active") == (record["active_ns"] is not None),
              "frozen outcome")
        revisions = policies[name]
        changes = compact_history(revisions)
        labels = sorted({reason for e in changes for reason in e["rejection_reasons"]})
        diagnostics = sorted({c["diagnostic"] for e in changes for c in e["conditions"] if "diagnostic" in c})
        last = changes[-1] if changes else {}
        at_freeze = next((e for e in reversed(changes) if e["mono_ns"] <= cutoff), {})
        first_reject = next((e for e in changes if e["rejection_reasons"]), {})
        last_rv = next(reversed(revisions), None)
        receipts, failures = report_history(name, reports[name], verdicts, revisions, close)
        valid = sum(r["valid"] for r in receipts)
        output.append(dict(
            attempt=slot["attempt"], slot=slot["slot"], series=slot["series"], pilot=slot["pilot"],
            uid=person["uid"], name=name, outcome=person["outcome"], pilot_boot_id=pilot["boot"],
            request_ns=record["request_ns"], decision_ns=record["decision_ns"], active_ns=record["active_ns"],
            policy_revisions=len(revisions), policy_changes=len(changes), policy_rejected=bool(labels),
            rejection_reasons=compact(labels), rejection_diagnostics=compact(diagnostics),
            first_rejection_ns=first_reject.get("mono_ns"), first_rejection_rv=first_reject.get("rv"),
            decision_at_freeze=at_freeze.get("decision"), rejected_at_freeze=bool(at_freeze.get("rejection_reasons")),
            verification_at_freeze=at_freeze.get("verification"), bound_at_freeze=at_freeze.get("uid_bound"),
            first_ready_mark_ns=first(changes, lambda e: e["ready_mark"]),
            first_active_watch_ns=first(changes, lambda e: e["ready_mark"] and e["decision"] == "active"
                                        and e["uid_bound"] and not e["rejection_reasons"]),
            last_policy_rv=last_rv, last_policy_ns=revisions[last_rv][1] if last_rv else None,
            last_decision=last.get("decision"), last_verification=last.get("verification"),
            last_bound=last.get("uid_bound"), policy_history=compact(changes),
            reports_signed=len(receipts), reports_signature_verified=sum(r["signature_verified"] for r in receipts),
            reports_valid=valid, reports_rejected=len(receipts)-valid,
            reports_positive=sum(r["valid"] and r["authorized_and_compliant"] for r in receipts),
            reports_rejected_with_positive_flag=sum(not r["valid"] and r["authorized_and_compliant"] for r in receipts),
            report_rejection_checks=compact(failures), report_history=compact(receipts),
            freeze_ns=cutoff, snapshot_ns=snapshot, report_observation_end_ns=max(snapshot, last_report),
            observation_end_ns=end, closed_ns=close))
    if "audit" in metrics:
        checked = {(r["name"], str(r["rv"])): r for r in metrics["audit"]}
        check(checked.keys() == verdicts.keys() and len(checked) == len(metrics["audit"]), "audit coverage")
        for key, r in checked.items():
            value = verdicts[key][1]["result"]
            rejected = sorted(c["name"] for c in value["checks"] if not c["passed"])
            check(r["valid"] is value["valid"] and sorted(r["rejected_by"]) == rejected
                  and r["authorized_and_compliant"] is value["authorized_and_compliant"], "replayed verdict")
    return output


def analyze(folder, metrics):
    """Return one CSV-ready row per requested name from a closed public archive."""
    folder = Path(folder)
    slot = json.loads((folder/"slot.json").read_bytes())
    with (folder/"pilot.jsonl").open("rb") as stream:
        return summarize(slot, metrics, (json.loads(line) for line in stream))
