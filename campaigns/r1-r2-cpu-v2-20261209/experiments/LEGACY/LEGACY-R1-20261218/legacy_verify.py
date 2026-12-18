"""Public, offline appraisal of historical E4 rerun evidence. See LEGACY_VERIFY.md."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# QCPU baseline, also checked by the public R calibration. Never use a receipt as a pin.
PINS = {
    "runtimeguard-worker-a": "d92dfc9cd1c2bb66e788931d0fa2b9a42cd2a5069808e557c3bfbdf531bd81ec",
}
HASH = re.compile("[0-9a-f]{64}")
LIMIT = 4 << 20
BEHAVIOR = ("execAllowed", "execDenied", "fileOpenAllowed", "fileOpenDenied",
            "connectAllowed", "connectDenied", "deviceAccessAllowed", "deviceAccessDenied")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def seconds(value):
    if not value:
        return -62135596800  # Go time.Time's zero value at UTC year 1
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    check(instant.tzinfo is not None, "missing UTC offset")
    return int(instant.timestamp())


def payload(obj):
    """Reconstruct evidence.PayloadFromObject, including omitted zero-valued counters."""
    spec, s = obj["spec"], obj["status"]
    policy, target = spec["policyRef"], spec["targetRef"]
    sig, integrity = s["signature"], s["agentIntegrity"]
    behavior = {re.sub("[A-Z]", lambda m: "_" + m[0].lower(), k): s.get("behavior", {}).get(k, 0)
                for k in BEHAVIOR}
    p = dict(schema_version="runtime-placement-evidence/v1",
             policy_ref_name=policy["name"], policy_ref_namespace=policy["namespace"],
             target_ref_name=target["name"], target_ref_namespace=target["namespace"],
             decision_id=s.get("decisionID", ""), decision_hash=s.get("decisionHash", ""),
             policy_hash=s.get("policyHash", ""), policy_generation=s.get("policyGeneration", 0),
             monitor_id=s.get("monitorID", ""), node_name=spec["nodeName"],
             pod_uid=s.get("podUID", ""), cgroup_id=s.get("cgroupID", ""),
             conformance=s.get("conformance", ""), evidence_mode=s.get("evidenceMode", ""),
             agent_image_digest=integrity.get("imageDigest", ""),
             agent_digest_verified=integrity.get("digestVerified", False),
             behavior=behavior, evidence_sequence=s.get("evidenceSequence", 0),
             drop_count=s.get("dropCount", 0),
             events_dropped_since_last_evidence=s.get("eventsDroppedSinceLastEvidence", 0),
             monitor_epoch=s.get("monitorEpoch", ""), last_heartbeat=seconds(s.get("lastHeartbeat")),
             hook_set_digest=s.get("hookSetDigest", ""), authorization_state=s.get("authorizationState", ""),
             last_authorization_sync_unix=seconds(s.get("lastAuthorizationSync")),
             issued_at=seconds(sig["issuedAt"]), expires_at=seconds(sig["expiresAt"]))
    if s.get("previousEvidenceDigest"):
        p["previous_evidence_digest"] = s["previousEvidenceDigest"]
    if s.get("revokedAt") and seconds(s["revokedAt"]) not in (0, -62135596800):
        p["revoked_at_unix"] = seconds(s["revokedAt"])
    for value in [*p.values(), *behavior.values()]:
        if type(value) is int:
            check(abs(value) < 2**53, "counter outside exact JSON numeric domain")
    return p


def canonical(obj):
    # Go encoding/json's HTML and line-separator escaping applies to signed strings.
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    for c in "<>&\u2028\u2029":
        data = data.replace(c, "\\u%04x" % ord(c))
    return data.encode()


def signature(obj, pin):
    p = payload(obj)
    data = canonical(p)
    digest = hashlib.sha256(data).hexdigest()
    sig = obj["status"]["signature"]
    ok = bool(re.fullmatch("[0-9a-fA-F]{128}", sig["signature"]))
    if ok:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(bytes.fromhex(sig["signature"]), data)
        except InvalidSignature:
            ok = False
    return p, dict(payload_digest=digest, digest_match=digest == sig.get("payloadDigest"), ed25519=ok)


def policy_fields(policy):
    m, s = policy["metadata"], policy["spec"]
    return dict(name=m["name"], namespace=m["namespace"], generation=m["generation"],
                target=s["targetRef"], binding=s.get("binding", {}), derivation=s.get("derivation", {}),
                expected=s.get("agentIntegrity", {}).get("expectedImageDigest", ""))


def appraise(obj, p, audit, policy, now):
    """Recompute the CPU verifier's 45-second profile, including negative verdicts."""
    sig = obj["status"]["signature"]
    age = now - p["issued_at"]
    seq = p["evidence_sequence"]
    previous = p.get("previous_evidence_digest", "")
    checks = {}

    def add(key, status):
        checks[key] = bool(status)

    add("signature-algorithm", sig.get("algorithm") == "ed25519")
    add("monitor-id", p["monitor_id"] and p["monitor_id"] == sig.get("keyIdentifier"))
    add("signature", audit["digest_match"] and audit["ed25519"])
    add("freshness-issued", 0 < p["issued_at"] <= now + 60)
    add("freshness-expires", p["expires_at"] > 0 and now <= p["expires_at"])
    add("freshness-max-age", 0 <= age <= 45)
    add("freshness-sequence", seq > 0)
    add("freshness-previous-digest", HASH.fullmatch(previous) if previous else seq == 1)
    add("policy-ref", (p["policy_ref_name"], p["policy_ref_namespace"]) == (policy["name"], policy["namespace"]))
    add("target-ref", (p["target_ref_name"], p["target_ref_namespace"]) ==
        (policy["target"]["name"], policy["target"]["namespace"]))
    binding, derived = policy["binding"], policy["derivation"]
    add("decision-id", p["decision_id"] and p["decision_id"] == binding.get("decisionID"))
    add("decision-hash", HASH.fullmatch(p["decision_hash"]) and p["decision_hash"] == derived.get("decisionHash"))
    add("policy-hash", HASH.fullmatch(p["policy_hash"]) and p["policy_hash"] == derived.get("policyHash"))
    add("policy-generation", 0 < p["policy_generation"] == policy["generation"])
    if binding.get("podUID"):
        add("pod-uid", p["pod_uid"] == binding["podUID"])
    if binding.get("nodeIdentity"):
        add("node-identity", p["node_name"] == binding["nodeIdentity"])
    add("agent-image-digest", p["agent_digest_verified"] and p["agent_image_digest"] == policy["expected"])
    add("observation-completeness", p["conformance"] != "incomplete")
    add("monitor-heartbeat-fresh", 0 <= now - p["last_heartbeat"] <= 45)
    add("monitor-epoch-present", p["monitor_epoch"])
    add("hook-set-digest-present", p["hook_set_digest"])
    add("authorization-state-present", p["authorization_state"] in ("authorized", "revoked"))
    add("authorization-currency", 0 <= now - p["last_authorization_sync_unix"] <= 45)
    positive = (p["authorization_state"] == "authorized" and p["conformance"] == "conform"
                and checks["authorization-currency"])
    return dict(valid=all(checks.values()), freshness_seconds=age,
                authorized_and_compliant=positive, checks=checks)


def compare(row, obj, p, audit, policy, pin, received):
    now = row["now"] // 10**9
    expected = appraise(obj, p, audit, policy, now)
    options = ["--max-age", "45s", "--max-authorization-age", "45s", "--evidence-file", "evidence.json",
               "--policy-file", "policy.json", "--public-key-hex", pin, "--now-unix", str(now)]
    actual = row["result"]
    observed = [(c["name"], c["passed"]) for c in actual.get("checks", [])]
    mismatch = []
    if canonical(observed) != canonical(list(expected["checks"].items())):
        mismatch.append("checks")
    for field in ("valid", "freshness_seconds", "authorized_and_compliant"):
        if canonical(actual.get(field)) != canonical(expected[field]):
            mismatch.append(field)
    if type(row["rc"]) is not int or row["rc"] != int(not expected["valid"]):
        mismatch.append("exit")
    if row["options"] != options:
        mismatch.append("options")
    if type(row["received"]) is not int or row["received"] != received:
        mismatch.append("receipt_time")
    return dict(disagreements=mismatch, rejected_by=[k for k, v in expected["checks"].items() if not v],
                online_rejected_by=[k for k, v in observed if not v], now=now,
                valid=expected["valid"], online_valid=actual.get("valid"),
                authorized_and_compliant=expected["authorized_and_compliant"])


def unique(items):
    result = {}
    for key, value in items:
        check(key not in result, f"duplicate JSON key {key}")
        result[key] = value
    return result


def identifier(value):
    check(type(value) is str and value and value.strip() == value, "bad identifier")
    return value


def ns(value):
    check(type(value) is int and 0 <= value < 2**64, "invalid nanoseconds")
    return value


def archived_digest(raw):
    """SHA-256 of exactly the top-level obj value in the UTF-8 journal line."""
    text = raw.decode("utf-8").strip()
    decoder = json.JSONDecoder()
    pos = 1
    while pos < len(text):
        pos = re.compile(r"\s*").match(text, pos).end()
        key, pos = decoder.raw_decode(text, pos)
        pos = re.compile(r"\s*:\s*").match(text, pos).end()
        _, end = decoder.raw_decode(text, pos)
        if key == "obj":
            return hashlib.sha256(text[pos:end].encode("utf-8")).hexdigest()
        pos = re.compile(r"\s*,?").match(text, end).end()
    raise ValueError("no archived object")


def scan(folder, slot, counts):
    names = slot["names"]
    created, policies, reports, receipts = {}, {}, {}, {}
    snapshot_reports = {}
    closed = snapshot = pilot = None
    with (folder / "pilot.jsonl").open("rb") as f:
        line = 0
        while raw := f.readline(LIMIT + 1):
            line += 1
            check(len(raw) <= LIMIT, f"oversize line {line}")
            event = json.loads(raw, object_pairs_hook=unique)
            kind = event["kind"]
            if kind not in ("pilot", "created", "policy", "report", "verdict", "unmatched",
                            "report_snapshot", "snapshot", "closed"):
                continue
            check(closed is None, "events after closure")
            if kind == "pilot":
                check(pilot is None and event["slot"] == slot["slot"] and
                      event["attempt"] == slot["attempt"] and event["clock"] == "CLOCK_MONOTONIC",
                      "pilot or attempt mismatch")
                pilot = event
                continue
            if kind == "snapshot":
                check(snapshot is None, "duplicate final listing")
                snapshot = event
                continue
            if kind == "closed":
                closed = event
                continue
            if kind == "created":
                name, uid = event["name"], identifier(event["uid"])
                check(name in names and name not in created and uid not in created.values(),
                      f"unknown or duplicate creation at line {line}")
                created[name] = uid
                continue
            if kind in ("verdict", "unmatched"):
                check(kind != "unmatched", f"unmatched policy at line {line}")
                key = event["name"], str(event["rv"])
                check(key not in receipts, f"duplicate verdict for {key}")
                receipts[key] = (line, event)
                continue
            obj = event["obj"]
            meta = obj["metadata"]
            name = identifier(meta["name"])
            key = name, identifier(meta["resourceVersion"])
            check(name in names, f"unknown name at line {line}")
            if kind == "policy":
                digest = archived_digest(raw)
                if key in policies:
                    check(policies[key][2] == digest, f"conflicting policy {key}")
                    continue
                policies[key] = line, policy_fields(obj), digest
                continue
            status = obj.get("status", {})
            if kind == "report_snapshot":
                check(snapshot is None and key not in snapshot_reports, "duplicate or late final object")
                if status.get("signature", {}).get("signature"):
                    snapshot_reports[key] = canonical(obj)
                else:
                    check(not status.get("evidenceSequence"), f"missing final signature for {key}")
                    counts["snapshot_unsigned"] += 1
                continue
            if not status.get("signature", {}).get("signature"):
                check(not status.get("evidenceSequence"), f"missing signature for {key}")
                counts["unsigned"] += 1
                continue
            check(event.get("event") != "DELETED", f"unexpected signed deletion {key}")
            digest = archived_digest(raw)
            received = ns(event["mono_ns"])
            if key in reports:
                check(reports[key]["sha256"] == digest, f"conflicting report {key}")
                reports[key]["notifications"].append((line, received))
                counts["duplicates"] += 1
                continue
            reports[key] = dict(obj=obj, sha256=digest, notifications=[(line, received)])
    check(pilot is not None and closed is not None, "open journal")
    check(snapshot is not None and snapshot["signed"] == len(snapshot_reports), "missing final listing")
    for key, body in snapshot_reports.items():
        check(key in reports and canonical(reports[key]["obj"]) == body, f"unmatched snapshot {key}")
    counts["snapshot_signed"] = len(snapshot_reports)
    check(type(closed["verdicts"]) is int and closed["verdicts"] == len(receipts),
          "verdict count at closure")
    check(reports.keys() == receipts.keys(), "missing or orphan verifier receipt")
    return created, policies, reports, receipts


def verify(folder, *, boot_id, project, pins_path=None, include_e1=False):
    """Return reports and evidence for overlap.py, plus per-revision audit and counts.

    project(issued_s, received_ns, uid) supplies inclusive signing bounds in
    worker monotonic nanoseconds. Only valid revisions need an interval.
    """
    folder = Path(folder)
    path = Path(pins_path) if pins_path is not None else Path(__file__).with_name("pins.json")
    check(json.loads(path.read_bytes(), object_pairs_hook=unique) == PINS, "wrong enrollment pins")
    slot = json.loads((folder / "slot.json").read_bytes(), object_pairs_hook=unique)
    check(slot["series"] == "E4" or include_e1 and slot["series"] == "E1", "only E4 uses this report join")
    names = slot["names"]
    check(isinstance(names, dict) and len(names) == int(slot["pods"]) and
          set(names.values()) == {"runtimeguard-worker-a"}, "wrong E4 placement")
    attempt = identifier(slot["attempt"])
    namespace = identifier(slot["namespace"])
    identifier(boot_id)
    counts = Counter(unsigned=0, duplicates=0, signed=0, signature_verified=0,
                     valid=0, rejected=0, positive=0)
    created, policies, reports, receipts = scan(folder, slot, counts)
    evidence, rows, audit = [], [], []
    for key, report in reports.items():
        name, rv = key
        obj = report["obj"]
        sha = report["sha256"]
        check(name in created, f"unknown Pod for {key}")
        uid, node = created[name], names[name]
        evidence.append(dict(uid=uid, sha256=sha))
        receipt_line, receipt = receipts[key]
        policy_rv = str(receipt["policy_rv"])
        check((name, policy_rv) in policies, f"no recorded policy revision for {key}")
        policy_line, policy, policy_sha = policies[name, policy_rv]
        unbound = not policy["binding"]
        check(policy["namespace"] == namespace and
              policy["target"]["name"] == name and policy["target"]["namespace"] == namespace and
              (unbound or (policy["binding"].get("podUID") == uid and policy["binding"].get("nodeIdentity") == node)),
              f"policy outside deployment for {key}")
        check(obj["metadata"]["namespace"] == "aiops-system", f"wrong evidence namespace for {key}")
        matching = [(i, t) for i, t in report["notifications"] if t == receipt["received"]]
        check(matching, f"unknown watch receipt time for {key}")
        line, received = matching[0]
        check(line < receipt_line and policy_line < receipt_line, f"verdict precedes inputs for {key}")
        pin = PINS[node]
        p, facts = signature(obj, pin)
        ns(receipt["now"])
        comparison = compare(receipt, obj, p, facts, policy, pin, received)
        check(not comparison["disagreements"], f"receipt disagreement for {key} {comparison['disagreements']}")
        row = dict(attempt=attempt, node=node, boot_id=boot_id, uid=uid, sha256=sha,
                   verdict=receipt["result"])
        if unbound:
            # A rejected policy can carry a target without a populated binding.
            # The real verifier then omits both optional binding checks. Admit
            # this observation only as a failure, never as verified coverage.
            check(not comparison["valid"] and {"decision-id","decision-hash","policy-hash"}
                  <= set(comparison["rejected_by"]) and p["pod_uid"]==uid and p["node_name"]==node
                  and facts["ed25519"] and facts["digest_match"] and p["target_ref_name"]==name
                  and p["target_ref_namespace"]==namespace, f"policy outside deployment for {key}")
            row["unbound_rejection"]=True
            comparison["unbound_rejection"]=True
            counts["unbound_revisions"]+=1
        counts["signed"] += 1
        counts["signature_verified"] += int(facts["digest_match"] and facts["ed25519"])
        if comparison["valid"]:
            if slot["series"]=="E4" or project is not None:
                lo, hi = project(p["issued_at"], received, uid)
                check(ns(lo) <= ns(hi), "reversed signing interval")
                row["signed_ns"] = [lo, hi]
            counts["valid"] += 1
            counts["positive"] += int(comparison["authorized_and_compliant"])
        else:
            counts["rejected"] += 1
            for reason in comparison["rejected_by"]:
                counts["reject_" + reason] += 1
        audit.append(dict(attempt=attempt, name=name, uid=uid, reported_uid=p["pod_uid"],
                          node=node, boot_id=boot_id, rv=rv, line=line, sha256=sha,
                          policy_rv=policy_rv, policy_line=policy_line, policy_sha256=policy_sha,
                          receipt_line=receipt_line, received_ns=received, issued_s=p["issued_at"],
                          mode=p["evidence_mode"], sequence=p["evidence_sequence"],
                          signed_ns=row.get("signed_ns"), **facts, **comparison))
        rows.append(row)
    counts["created"] = len(created)
    return dict(reports=rows, evidence=evidence, audit=audit, counts=dict(counts))
