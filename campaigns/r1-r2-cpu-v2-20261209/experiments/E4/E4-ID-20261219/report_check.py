"""Offline signature and identity checks for QCPU RuntimePlacementEvidence.

The caller supplies the public key for the expected worker independently of
the report. Retain the report's complete spec and status, including signature,
plus metadata.name, namespace, uid and resourceVersion for provenance.

The LEGACY-R1-20261218 legacy_verify.py payload, canonicalization and Ed25519
routines are included here to make the replay standalone. The tests compare
the results with that pinned implementation on existing public observations.
The mappings follow operator/pkg/evidence/evidence.go, PayloadFromObject.
"""
from datetime import datetime
import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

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
    # The current v1 Go payload omits false lossUnknown. A trust binding
    # belongs to a different signing profile from the QCPU Ed25519 agent.
    check(not s.get("trustBinding"), "unexpected signature profile")
    if s.get("lossUnknown"):
        check(s["lossUnknown"] is True, "lossUnknown must be boolean")
        p["loss_unknown"] = True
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


def verify_report(obj, public_hex, *, namespace, name, uid, node, generation, policy_name=None):
    """Check one signed T against an independent Pod and policy record.

    The policy defaults to the Pod name unless specified. The UID
    is the Pod UID. generation is the policy generation. Report metadata is
    retained separately because it is outside the agent's signed payload.

    valid covers signature, references, worker, Pod UID and generation.
    Freshness, decision and policy hashes, authorization, behavior, chain
    continuity and the agent image must be evaluated separately. A malformed
    or unsigned input raises ValueError. Signed observations remain accessible
    alongside their checks so that earlier generations can be distinguished.
    """
    check(all(isinstance(x, str) and x for x in (namespace, name, uid, node)),
          "expected nonempty identity fields")
    check(type(generation) is int and generation > 0, "expected positive policy generation")
    check(isinstance(public_hex, str) and re.fullmatch(r"[a-fA-F0-9]{64}", public_hex.strip()),
          "expected an independently selected Ed25519 public key")
    try:
        meta, status = obj.get("metadata", {}), obj["status"]
        sig = status["signature"]
        p, facts = signature(obj, public_hex.strip())
        present = {key: status["behavior"][key] for key in BEHAVIOR if key in status.get("behavior", {})}
    except (AttributeError, KeyError, TypeError, OverflowError) as err:
        raise ValueError("incomplete or malformed signed report") from err

    algorithm_match = sig.get("algorithm") == "ed25519"
    monitor_match = bool(p["monitor_id"] and p["monitor_id"] == sig.get("keyIdentifier"))
    signed = algorithm_match and monitor_match and facts["digest_match"] and facts["ed25519"]
    policy_match = (p["policy_ref_namespace"], p["policy_ref_name"]) == (namespace, policy_name or name)
    target_match = (p["target_ref_namespace"], p["target_ref_name"]) == (namespace, name)
    uid_match = p["pod_uid"] == uid
    node_match = p["node_name"] == node
    identity = policy_match and target_match and uid_match and node_match
    gen_match = type(p["policy_generation"]) is int and p["policy_generation"] == generation
    # The signed v1 payload restores omitted counters to zero. Preserve which
    # counters were explicitly present in the object for descriptive analysis.
    count = sum(p["behavior"].values())
    return dict(**p, **facts, signature=signed, valid=signed and identity and gen_match,
                algorithm_match=algorithm_match, monitor_match=monitor_match,
                uid_match=uid_match, node_match=node_match, policy_match=policy_match,
                target_match=target_match, identity_match=identity, generation_match=gen_match,
                uid=p["pod_uid"], node=p["node_name"], generation=p["policy_generation"],
                name=p["target_ref_name"], namespace=p["target_ref_namespace"],
                mode=p["evidence_mode"], sequence=p["evidence_sequence"],
                observations=count, recorded_events=count, observed_behavior=present,
                drop_count_present="dropCount" in status,
                events_dropped_present="eventsDroppedSinceLastEvidence" in status,
                report_name=meta.get("name"), report_namespace=meta.get("namespace"),
                report_uid=meta.get("uid"), resource_version=meta.get("resourceVersion"),
                public_key_sha256=hashlib.sha256(bytes.fromhex(public_hex)).hexdigest())
