#!/usr/bin/env python3
"""Independent offline E9 report signature and receipt replay. See VERIFY.md."""
import argparse
from collections import Counter
import contextlib
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tarfile
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Registered in the earlier two-node T experiment. Never take the key from a receipt.
PINS = {
    "runtimeguard-worker-a": "f072d3349f243eeca6182065bfcaf828e9d99bf52984269748709bf4a5d6b3a0",
    "runtimeguard-worker-b": "e9be76f0ea8d80467160da257fbf06ddf38de463d73926b51e704e1dee38eebf",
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
            check(abs(value) < 2**53, "counter outside exact E9 JSON numeric domain")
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
    """Recompute the original verifier's E9 profile, including negative verdicts."""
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
    if row["rc"] != int(not expected["valid"]):
        mismatch.append("exit")
    if row["options"] != options:
        mismatch.append("options")
    if row["received"] != received:
        mismatch.append("receipt_time")
    return dict(disagreements=mismatch, rejected_by=[k for k, v in expected["checks"].items() if not v],
                online_rejected_by=[k for k, v in observed if not v], now=now,
                valid=expected["valid"], online_valid=actual.get("valid"),
                authorized_and_compliant=expected["authorized_and_compliant"])


def index(db, line, data, counts):
    event = json.loads(data)
    kind = event["kind"]
    if kind == "schedule":
        start = event["start_ns"]
        db.execute("INSERT INTO window VALUES (1,?,?)", (start, start + event["duration_s"] * 10**9))
        return
    if kind == "verdict":
        db.execute("INSERT INTO verdict VALUES (?,?,?,?)", (event["name"], str(event["rv"]), line, data))
        counts["verdicts"] += 1
        return
    if kind not in ("report", "policy"):
        return
    obj = event["obj"]
    meta = obj["metadata"]
    name, rv = meta["name"], str(meta["resourceVersion"])
    if kind == "policy":
        db.execute("INSERT INTO policy VALUES (?,?,?,?)", (name, rv, line, canonical(policy_fields(obj))))
        return
    if not obj.get("status", {}).get("signature", {}).get("signature"):
        counts["unsigned"] += 1
        if obj.get("status", {}).get("evidenceSequence"):
            counts["signature_missing"] += 1
        return
    db.execute("INSERT INTO report VALUES (?,?,?,?,?,?)",
               (name, rv, line, event["mono_ns"], int(event.get("event") == "DELETED"), canonical(obj)))


def scan(d, db, counts):
    raw = d / "raw.tar.gz"
    manifest = json.loads((d / "manifest.json").read_bytes())
    digest = hashlib.sha256()
    with raw.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    check(digest.hexdigest() == manifest["sha256"], "archive SHA-256 mismatch")
    db.executescript("""
        PRAGMA cache_size=-4096;
        CREATE TABLE window(id PRIMARY KEY,start_ns,stop_ns);
        CREATE TABLE policy(name,rv,line,data,PRIMARY KEY(name,rv));
        CREATE TABLE report(name,rv,line,received,deleted,data,PRIMARY KEY(name,rv));
        CREATE TABLE verdict(name,rv,line,data,PRIMARY KEY(name,rv));
    """)
    seen = {}
    slot = None
    with tarfile.open(raw, "r|gz") as archive:
        for item in archive:
            check(item.isfile() and item.name not in seen and item.name in manifest["members"], "archive index")
            digest = hashlib.sha256()
            with archive.extractfile(item) as stream:
                if item.name == "pilot.jsonl":
                    line = 0
                    while data := stream.readline(LIMIT + 1):
                        check(len(data) <= LIMIT, "oversize journal line")
                        digest.update(data)
                        line += 1
                        index(db, line, data, counts)
                elif item.name == "slot.json":
                    check(item.size < LIMIT, "oversize slot")
                    data = stream.read()
                    digest.update(data)
                    slot = json.loads(data)
                else:
                    for data in iter(lambda: stream.read(1 << 20), b""):
                        digest.update(data)
            seen[item.name] = digest.hexdigest()
    check(seen == manifest["members"], "archive member SHA-256 mismatch")
    check(slot and slot["attempt"] == d.name and slot == json.loads((d / "slot.json").read_bytes()), "slot mismatch")
    check(re.fullmatch("run-rgs-e9-[a-f0-9]{12}", slot["namespace"]), "unexpected namespace")
    counts["journal"] = int("pilot.jsonl" in seen)
    return slot


def attest(obj, slot, counts, source):
    name = obj["metadata"]["name"]
    node = slot["names"][name]
    pin = PINS[node]
    p, audit = signature(obj, pin)
    if p["node_name"] != node or p["target_ref_name"] != name or p["target_ref_namespace"] != slot["namespace"]:
        counts["scope_mismatch"] += 1
        audit["scope_mismatch"] = True
    counts[source + "_signed"] += 1
    counts[source + "_verified"] += int(audit["ed25519"] and audit["digest_match"])
    if not (audit["ed25519"] and audit["digest_match"]):
        counts["signature_failures"] += 1
    return p, audit, pin


def hash_pair(db, p, source_line):
    """Describe archived hash agreement only. Never substitute a policy for the one used live."""
    matches = {}
    if p["pod_uid"] and HASH.fullmatch(p["decision_hash"]) and HASH.fullmatch(p["policy_hash"]):
        query = "SELECT rv,line,data FROM policy WHERE name=? ORDER BY line"
        for rv, line, data in db.execute(query, (p["policy_ref_name"],)):
            other = json.loads(data)
            if (other["namespace"] == p["policy_ref_namespace"]
                    and other["target"]["namespace"] == p["target_ref_namespace"]
                    and other["target"]["name"] == p["target_ref_name"]
                    and other["binding"].get("podUID") == p["pod_uid"]
                    and other["derivation"].get("policyHash") == p["policy_hash"]
                    and other["derivation"].get("decisionHash") == p["decision_hash"]):
                matches.setdefault(other["generation"], dict(generation=other["generation"], first_policy_line=line,
                                                            first_policy_rv=rv, seen_before_report=line < source_line))
    if not matches:
        category = "no_match"
    elif len(matches) > 1:
        category = "ambiguous"
    elif p["policy_generation"] in matches:
        category = "same_generation"
    else:
        category = "other_generation"
    return dict(hash_pair=category, matches=list(matches.values()), declared_generation=p["policy_generation"],
                uid=p["pod_uid"], authorization_state=p["authorization_state"])


def verify(d, emit):
    result = json.loads((d / "result.json").read_bytes())
    counts = Counter()
    with tempfile.TemporaryDirectory() as temp, contextlib.closing(sqlite3.connect(Path(temp) / "index")) as db:
        slot = scan(d, db, counts)
        check(result["attempt"] == slot["attempt"], "attempt mismatch")
        context = dict(session=d.parent.name, attempt=d.name, status=result["status"], pilot=slot["pilot"])
        window = db.execute("SELECT start_ns, stop_ns FROM window").fetchone()
        query = """SELECT r.name,r.rv,r.line,r.received,r.deleted,r.data,v.line,v.data
                   FROM report r LEFT JOIN verdict v USING(name,rv) ORDER BY r.line"""
        for name, rv, line, received, deleted, raw, receipt_line, receipt in db.execute(query):
            obj = json.loads(raw)
            p, audit, pin = attest(obj, slot, counts, "watch")
            detail = dict(name=name, rv=rv, line=line, receipt_line=receipt_line)
            detail["in_window"] = window[0] <= received < window[1] if window else None
            if receipt is None:
                issue = "deletion" if deleted else "missing_receipt"
                counts[issue] += 1
                detail["issue"] = issue
            else:
                row = json.loads(receipt)
                policy_rv = str(row["policy_rv"])
                policy = db.execute("SELECT line,data FROM policy WHERE name=? AND rv=?", (name, policy_rv)).fetchone()
                detail["policy_rv"] = policy_rv
                if policy is None:
                    counts["missing_policy"] += 1
                    detail["issue"] = "missing_policy"
                else:
                    detail["policy_line"] = policy[0]
                    check_result = compare(row, obj, p, audit, json.loads(policy[1]), pin, received)
                    detail.update(check_result)
                    counts["compared"] += 1
                    counts["disagreements"] += bool(check_result["disagreements"])
                    counts["rejected"] += not check_result["valid"]
                    if (audit["ed25519"] and audit["digest_match"] and
                            {"decision-hash", "policy-hash"} <= set(check_result["rejected_by"])):
                        diagnostic = hash_pair(db, p, line)
                        detail.update(diagnostic)
                        counts["verified_hash_pair_rejected"] += 1
                        counts["hash_pair_" + diagnostic["hash_pair"]] += 1
                        if detail["in_window"]:
                            counts["in_window_hash_pair_" + diagnostic["hash_pair"]] += 1
                    for reason in check_result["rejected_by"]:
                        counts["reject_" + reason] += 1
            emit(dict(**context, source="watch", **detail, **audit))
        for name, rv, line in db.execute("""SELECT v.name,v.rv,v.line FROM verdict v LEFT JOIN report r
                                           USING(name,rv) WHERE r.line IS NULL ORDER BY v.line"""):
            counts["orphan_receipt"] += 1
            emit(dict(**context, source="watch", name=name, rv=rv, receipt_line=line, issue="orphan_receipt"))
        # Separate post-trial lists can repeat reports or include newer revisions without a live verdict.
        for final in sorted(d.parent.glob(slot["namespace"] + "-*.json.gz")):
            with gzip.open(final, "rb") as stream:
                body = stream.read(4 * LIMIT + 1)
            check(len(body) <= 4 * LIMIT, "oversize post-trial snapshot")
            for number, obj in enumerate(json.loads(body), 1):
                if not obj.get("status", {}).get("signature", {}).get("signature"):
                    counts["cleanup_unsigned"] += 1
                    continue
                _, audit, _ = attest(obj, slot, counts, "cleanup")
                name, rv = obj["metadata"]["name"], str(obj["metadata"]["resourceVersion"])
                watched = db.execute("SELECT line FROM report WHERE name=? AND rv=?", (name, rv)).fetchone()
                counts["cleanup_also_watched"] += int(bool(watched))
                emit(dict(**context, source="cleanup", file=final.name, index=number, name=name, rv=rv,
                          watch_line=watched[0] if watched else None, **audit))
    return dict(**context, counts=dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--rows", type=Path, help="new per-observation JSONL file")
    args = parser.parse_args()
    check(json.loads((args.root / "pins.json").read_bytes()) == PINS, "T pins differ")
    paths = sorted((args.root / "sessions").glob("*/*/result.json"))
    check(paths, "no closed E9 attempts")
    failed = False
    totals = {}
    with args.rows.open("x", encoding="utf-8", newline="\n") if args.rows else contextlib.nullcontext() as output:
        def emit(row):
            if output:
                print(json.dumps(row, sort_keys=True, separators=(",", ":")), file=output)

        for result in paths:
            try:
                summary = verify(result.parent, emit)
            except Exception as exc:
                print(json.dumps(dict(error=str(exc), attempt=result.parent.name)), flush=True)
                failed = True
                continue
            print(json.dumps(summary, sort_keys=True), flush=True)
            group = ("pilot" if summary["pilot"] else "formal") + "_" + summary["status"]
            c = Counter(summary["counts"])
            totals.setdefault(group, Counter()).update(c)
            totals[group]["attempts"] += 1
            if (any(c[k] for k in ("signature_failures", "signature_missing", "scope_mismatch", "disagreements",
                                   "missing_policy", "orphan_receipt", "missing_receipt"))
                    or (summary["status"] == "ok" and not c["compared"])):
                failed = True
    print(json.dumps(dict(totals=totals, failed=failed), sort_keys=True))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
