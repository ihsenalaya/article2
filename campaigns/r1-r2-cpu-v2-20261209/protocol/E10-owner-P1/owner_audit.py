"""Owner-profile verifier embedded in the measured P1 preflight.

The old GPU profile is admissible only inside the original device-pair
calibration, on distinct UIDs and leaves. No legacy model grant is accepted.
"""
import hashlib
import re
from types import FunctionType, SimpleNamespace
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

P1_PROFILE = "runtime-guard-policy-derivation/nvidia-owner-v1"
P1_RIGHTS = "ef3556895f7171f22b3f0fe06822df1906ed0f962edec5cd0bc06a8fbc952a5a"
P1_KEYS = (
    ("profile", "profile"), ("opa_decision_id", "opaDecisionID"),
    ("rego_revision", "regoRevision"), ("opa_input_sha256", "opaInputSHA256"),
    ("opa_response_sha256", "opaResponseSHA256"), ("require_vm", "requireVM"),
    ("require_gpu", "requireGPU"), ("max_age_seconds", "maxAgeSeconds"),
    ("vm_pcr_sha256", "vmPCRSHA256"), ("gpu_ueid_sha256", "gpuUEIDSHA256"),
)
P1_REQUESTS = ("exec_policy_request", "file_policy_request", "network_policy_request", "gpu_access_request")
P1_ORDER = ("decision_id decision_version decision_epoch decision_nonce pod_uid pod_spec_hash image_digest "
            "model_digest node_identity gpu_identity runtime_class evidence_hash policy_hash key_identifier "
            "issued_at expires_at").split() + list(P1_REQUESTS) + ["owner_requirements"]


def _p1_need(ok, why):
    if not ok:
        raise ValueError(why)


def _p1_digest(s):
    return type(s) is str and re.fullmatch("[a-f0-9]{64}", s) is not None


def _p1_project(a, d):
    owner = d["owner_requirements"]
    control = owner["profile"] == "control"
    fields = P1_KEYS[:-2] if control else P1_KEYS
    _p1_need(list(owner) == [key for key, _ in fields] and owner["profile"] in ("control", "enriched"),
             "owner profile encoding")
    _p1_need(re.fullmatch("r-[a-f0-9]{32}", owner["opa_decision_id"])
             and all(_p1_digest(owner[k]) for k, _ in fields if k.endswith("sha256") or k == "rego_revision")
             and owner["require_vm"] is True and owner["require_gpu"] is True
             and type(owner["max_age_seconds"]) is int and owner["max_age_seconds"] == 50,
             "owner constraints")
    requirements = {k: v for k, v in owner.items() if not k.startswith(("opa_", "rego_"))}
    response = dict(decision_id=owner["opa_decision_id"], allow=True, requirements=requirements,
                    policy_revision=owner["rego_revision"])
    _p1_need(a.digest(response) == owner["opa_response_sha256"], "OPA owner response mismatch")
    rights = {key: d[key] for key in P1_REQUESTS}
    _p1_need(d["policy_hash"] == a.digest(dict(rights, owner_requirements=owner)),
             "upstream owner policy mismatch")
    devices = dict(rights["gpu_access_request"])
    _p1_need(devices.pop("assignment_sha256") == d["evidence_hash"], "assignment digest mismatch")
    rights["gpu_access_request"] = devices
    _p1_need(a.digest(rights) == P1_RIGHTS, "changed workload rights")
    return {dest: owner[key] for key, dest in fields}


def _p1_clone(fn, **replacements):
    return FunctionType(fn.__code__, dict(fn.__globals__, **replacements),
                        fn.__name__, fn.__defaults__, fn.__closure__)


def install(audit, preflight=None, continuity=None):
    """Install on the P1 copy only. Return an explicit restore callback."""
    _p1_need(audit.PROFILE == "runtime-guard-policy-derivation/nvidia-v1", "unexpected base auditor")
    previous = []

    def replace(obj, name, value):
        previous.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    base = SimpleNamespace(**vars(audit))
    base.verify = _p1_clone(audit.verify, PROFILE=base.PROFILE, derive=base.derive)

    def derive(d, pins):
        return dict(base.derive(d, pins), ownerRequirements=_p1_project(base, d))

    def verify(token_bytes, spec, public, pins, now):
        tok = base.load(token_bytes)
        _p1_need(set(tok) == {"payload", "signature"}, "token shape")
        d = tok["payload"]
        _p1_need(list(d) == [k for k in P1_ORDER if k != "key_identifier" or k in d], "D wire order")
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(tok["signature"]), base.wire(d))
        base.validate_pins(d, pins["leaf"], now)
        _p1_need(d["decision_id"] == pins["decision"]["name"] == "d-" + pins["target"]["name"]
                 and pins["target"]["namespace"] == pins["decision"]["namespace"]
                 and _p1_digest(d["decision_nonce"]), "decision target")
        material = derive(d, pins)
        trace = dict(derivationVersion=P1_PROFILE, decisionHash=base.digest(d),
                     policyHash=base.digest(material), tokenHash=base.digest(tok),
                     evidenceHash=d["evidence_hash"], upstreamPolicyHash=d["policy_hash"])
        _p1_need(base.wire(spec, True) == base.wire(dict(material, derivation=trace), True), "owner D/P mismatch")
        return trace

    if preflight is not None:
        _p1_need(preflight.audit is audit, "preflight auditor mismatch")
        device_policy = _p1_clone(preflight.policy, audit=base)
        device_verify = _p1_clone(preflight.verified_policy, audit=base, policy=device_policy)
        pair = preflight.d1_verify_controls
        initial = preflight.validate

        def controls(samples, context, verify_dp):
            _p1_need(verify_dp is preflight.verified_policy, "unrecognized device verifier")
            return pair(samples, context, device_verify)

        def validate(receipt, public_hex, expected, now, action="E10"):
            result = initial(receipt, public_hex, expected, now, action)
            check_receipt(audit, receipt["body"], expected, now)
            return result

        replace(preflight, "d1_verify_controls", controls)
        replace(preflight, "validate", validate)

    replace(audit, "PROFILE", P1_PROFILE)
    replace(audit, "verify", verify)
    replace(audit, "derive", derive)
    if continuity is not None:
        replace(continuity, "correlate", wrap_continuity(audit, continuity.correlate))

    def restore():
        for obj, name, value in reversed(previous):
            setattr(obj, name, value)
        previous.clear()
    return restore


def _p1_component(x, family, issued, now, age):
    state = x["State"]
    if state == "valid":
        _p1_need(set(x) == {"State", "EvidenceSHA256", "ReferenceSHA256", "Issued"}
                 and all(_p1_digest(x[k]) for k in ("EvidenceSHA256", "ReferenceSHA256"))
                 and type(x["Issued"]) is int and 0 < x["Issued"] <= issued, "bad signed component")
        expiry = x["Issued"] + age
        status = dict(state="valid" if now < expiry else "expired",
                      evidenceSHA256=x["EvidenceSHA256"], referenceSHA256=x["ReferenceSHA256"])
        return status, expiry, "" if now < expiry else family + "Expired"
    reasons = {"absent": "ProofMissing", "expired": "Expired", "invalid": "Invalid",
               "acquisition_error": "AcquisitionError"}
    _p1_need(state in reasons and set(x) == {"State"}, "unverified proof digest")
    return dict(state=state), None, family + reasons[state]


def check_status(audit, raw, authority, policy, token_bytes, decision_key, pin, now, recipient=None):
    """Check a live or time-pinned observation. A valid denial is returned as such."""
    _p1_need(audit.PROFILE == P1_PROFILE and authority != decision_key, "owner auditor or signer")
    trace = audit.verify(token_bytes, policy["spec"], bytes.fromhex(decision_key), pin, now)
    payload = audit.load(token_bytes)["payload"]
    envelope = audit.load(raw)
    _p1_need(set(envelope) == {"Body", "Signature"}, "permit envelope")
    body = envelope["Body"]
    ordered = audit.wire(body)
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(authority)).verify(
        bytes.fromhex(envelope["Signature"]), b"RuntimeGuard/GPU/assignment/v1\0" + ordered)
    _p1_need(set(body) == set("Session Boot Container Name Binding Decision Policy Evidence KeyName "
                              "Challenge PID Issued Expires Leaf OwnerVerdict".split()), "permit shape")
    leaf = pin["leaf"]
    _p1_need(body["Decision"] == trace["decisionHash"] and body["Policy"] == trace["policyHash"]
             and policy["metadata"]["generation"] == leaf["Generation"]
             and audit.wire(body["Leaf"], True) == audit.wire(leaf, True)
             and type(body["PID"]) is int and body["PID"] > 0 and body["Name"] == "vllm"
             and all(_p1_digest(body[k]) for k in ("Container", "Binding", "Challenge", "Evidence"))
             and all(type(body[k]) is str and body[k] for k in ("Session", "KeyName", "Boot"))
             and all(type(body[k]) is int for k in ("Issued", "Expires"))
             and 0 < body["Issued"] <= now < body["Expires"] <= body["Issued"] + 15,
             "unrelated or expired assignment")
    q = policy["spec"]["ownerRequirements"]
    v = body["OwnerVerdict"]
    _p1_need(set(v) == {"VM", "GPU", "Recipient"} and _p1_digest(v["Recipient"])
             and (recipient is None or v["Recipient"] == recipient), "wrong recipient")
    vm, vm_exp, vm_error = _p1_component(v["VM"], "VM", body["Issued"], now, q["maxAgeSeconds"])
    gpu, gpu_exp, gpu_error = _p1_component(v["GPU"], "GPU", body["Issued"], now, q["maxAgeSeconds"])
    reason = vm_error or gpu_error
    valid = not reason
    if valid and q["profile"] == "enriched":
        if vm["referenceSHA256"] != q["vmPCRSHA256"]:
            reason = "VMReferenceMismatch"
        elif gpu["referenceSHA256"] != q["gpuUEIDSHA256"]:
            reason = "GPUReferenceMismatch"
    expiry = min(x for x in (vm_exp, gpu_exp, body["Expires"], payload["expires_at"]) if x is not None)
    projected = dict(vm=vm, gpu=gpu, verdictSHA256=hashlib.sha256(ordered).hexdigest(),
                     session=body["Session"], decisionHash=body["Decision"], policyHash=body["Policy"],
                     generation=leaf["Generation"], validUntil=expiry, allowed=not reason, valid=valid,
                     reason=reason or "Approved", containerID=body["Container"], podUID=leaf["UID"],
                     cgroupID=str(leaf["Cgroup"]), challengeSHA256=body["Challenge"])
    _p1_need(audit.wire(projected, True) == audit.wire(policy["status"]["attestation"], True),
             "status differs from authenticated observations")
    return projected


def check_receipt(audit, body, expected, now):
    """Called after the original preflight validates the signed receipt and T."""
    raw, authority = body["owner_permit"].encode(), body["owner_authority"]
    _p1_need(authority == expected.get("owner_assignment_key", authority), "assignment key drift")
    status = check_status(audit, raw, authority, body["policy"], body["token"].encode(),
                          expected["decision_key"], expected["admission"], now, expected.get("owner_recipient"))
    msg = audit.load(raw)["Body"]
    _p1_need(all(msg[k] == expected[v] for k, v in (
        ("Session", "session"), ("Boot", "boot"), ("PID", "pid"), ("Container", "container_id"),
        ("Binding", "binding_hash"), ("Evidence", "attestation_hash")))
        and status["allowed"] and status["valid"] and now < status["validUntil"], "inactive owner permit")
    return status


def wrap_continuity(audit, original):
    def correlate(raw, authority, observed, pin, decision_key, proof, policy, now):
        binding = original(raw, authority, observed, pin, decision_key, proof, policy, now)
        # Preserve the exact bytes in a string prior to outer receipt signing.
        policy.update(owner_permit=raw.decode(), owner_authority=authority)
        check_receipt(audit, policy, policy["context"], now)
        return binding
    return correlate


def check_denial(raw, status, point, node, key_name, now):
    """Verify a separate denial using the independently certified public point."""
    import json

    def unique(items):
        _p1_need(len(dict(items)) == len(items), "duplicate receipt field")
        return dict(items)

    envelope = json.loads(raw, object_pairs_hook=unique)
    b = envelope["Body"]
    _p1_need(set(envelope) == {"Body", "Signature"}
             and set(b) == {"Attestation", "Issued", "Node", "KeyName"}
             and b["KeyName"] == key_name and b["Node"] == node
             and type(b["Issued"]) is int and 0 <= now - b["Issued"] <= 15
             and b["Issued"] < status["validUntil"] and status["allowed"] is False
             and status["reason"] != "Approved"
             and json.dumps(b["Attestation"], sort_keys=True) == json.dumps(status, sort_keys=True),
             "mismatched or stale agent denial")
    # Go uses compact encoding/json with HTML escaping. All lab identifiers
    # are ASCII and the signed body is preserved in its original field order.
    signed = json.dumps(b, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for ch in "<>&\u2028\u2029":
        signed = signed.replace(ch, "\\u%04x" % ord(ch))
    sig = bytes.fromhex(envelope["Signature"])
    _p1_need(len(sig) == 64, "invalid TPM signature length")
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(point))
    key.verify(der, b"RuntimeGuard/owner-denial/v1\0" + signed.encode(), ec.ECDSA(hashes.SHA256()))
    return b
