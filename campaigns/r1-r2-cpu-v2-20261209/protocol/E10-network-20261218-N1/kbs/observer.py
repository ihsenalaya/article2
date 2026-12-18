"""Prospective audit-only C2 observation. No service is loaded or invoked here."""
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
import json

C2 = "259e12a4ebd3dcf9050301aa2fd85c6d46f1687655eaff88eb981bea03978175"
_scope = ContextVar("network_fourth_provenance", default=None)


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return sha256(raw).hexdigest()


def commitment(field, value):
    return digest(["RuntimeGuard/E10/network/v1", field, value])


@contextmanager
def capture():
    """Surround the fourth release on its own thread. Keep observations on error."""
    if _scope.get() is not None:
        raise ValueError("nested observation")
    notes = []
    token = _scope.set(notes)
    try:
        yield notes
    finally:
        _scope.reset(token)


def _observe(make):
    notes = _scope.get()
    if notes is not None:
        try:
            # Copy plain values. An unavailable observation invalidates the review.
            notes.append(json.loads(json.dumps(make(), allow_nan=False)))
        except Exception:
            notes.append({"event": "observation_failed"})


def snapshot(snap):
    keep = ("checked expires enrollment policy tip recipient platform allocation certificate "
            "derivation identity continuous_chain enforce active").split()
    _observe(lambda: dict(event="snapshot", **{k: snap[k] for k in keep}))


def decoded(raw, verdict):
    def record():
        return dict(event="native", stdout_sha256=sha256(raw).hexdigest(),
                    valid=verdict["valid"], authorized_and_compliant=verdict["authorized_and_compliant"],
                    checks=[dict(name=c["name"], passed=c["passed"]) for c in verdict["checks"]])
    _observe(record)


def decision(request, report, status, result, verdict, active, when, mono_ns, enrollment):
    def record():
        # No default zeroes for absent loss counters. Preserve missing fields as missing.
        keep = ("evidenceSequence authorizationState conformance lossUnknown "
                "eventsDroppedSinceLastEvidence decisionHash policyHash trustBinding "
                "policyGeneration cgroupID lastHeartbeat").split()
        signature = status.get("signature", {})
        return dict(event="assess", decision_time_s=when, mono_ns=mono_ns,
                    request_sha256=digest(request), native_tip=sha256(report).hexdigest(),
                    verifier_sha256=digest(result), verdict_sha256=digest(verdict),
                    enrollment_sha256=digest(enrollment), active=active,
                    uid=commitment("uid", status["podUID"]),
                    status={k: status[k] for k in keep if k in status},
                    validity={k: signature[k] for k in ("issuedAt", "expiresAt") if k in signature})
    _observe(record)


def instrument(source: str) -> str:
    """Return a staged copy only. Pin the original C2 source and preserve all verdict fields."""
    if sha256(source.encode()).hexdigest() != C2:
        raise ValueError("unreviewed C2 source")
    edits = [
        ("import base64,hashlib", "from kbs import observer as _observe_fourth\nimport base64,hashlib"),
        ("        return dict(valid=v['valid']",
         "        _observe_fourth.decoded(proc.stdout,v)\n        return dict(valid=v['valid']"),
        ("    return snap['active']", "    _observe_fourth.snapshot(snap)\n    return snap['active']"),
        ("    reason=assess(status,result,int(time.time()))",
         "    _at_ns=time.monotonic_ns()\n    _at_s=int(time.time())\n    reason=assess(status,result,_at_s)"),
        ("    return dict(valid=result['valid']", "    _verdict=dict(valid=result['valid']"),
        ("                same_request_without_T_would_pass=simulated)",
         "                same_request_without_T_would_pass=simulated)\n"
         "    _observe_fourth.decision(request,report,status,result,_verdict,active,_at_s,_at_ns,en)\n"
         "    return _verdict"),
    ]
    for before, after in edits:
        if source.count(before) != 1:
            raise ValueError("instrumentation anchor")
        source = source.replace(before, after)
    return source
