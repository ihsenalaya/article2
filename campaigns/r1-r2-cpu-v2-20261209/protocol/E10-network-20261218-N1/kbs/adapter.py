"""Assemble the fourth transaction from independently archived, detached evidence."""
import copy
from datetime import datetime
import json

from counterfactual import canonical, sha, PREMISES
from projection import enrich
from .observer import digest, commitment


def need(ok, what):
    if not ok:
        raise ValueError(what)


def fields(obj, names, where):
    need(type(obj) is dict and set(obj) == set(names.split()), where)


def number(n):
    need(type(n) is int and n > 0, "timestamp or sequence")
    return n


def pin(h):
    need(type(h) is str and len(h) == 64 and h != "0"*64 and
         all(c in "0123456789abcdef" for c in h), "missing digest")
    return h


def sec(value):
    if type(value) is int:
        return number(value)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    need(dt.tzinfo is not None, "UTC offset absent")
    return number(int(dt.timestamp()))


def request(raw, n):
    need(type(raw) is bytes, "request bytes")
    q = json.loads(raw)
    fields(q, "session sequence lot arm nonce box_digest", "request schema")
    need(canonical(q) == raw and number(q["lot"]) == number(q["sequence"]) == n and
         q["arm"] == "guard" and type(q["session"]) is str and q["session"], "canonical guarded request")
    pin(q["nonce"])
    pin(q["box_digest"])
    return q


def journal(records):
    """Project ordered C2 SELECT rows in memory. Never open a live database."""
    out, nonces, boxes = [], set(), set()
    for i, record in enumerate(records, 1):
        # C2 SELECT sid,n,lot,token,q,deadline,state,seq,reason FROM request ORDER BY n
        sid, n, lot, token, raw, deadline, state, sequence, reason = record
        q = request(raw, i)
        need(sid == q["session"] and token == q["nonce"] and number(n) == number(lot) == i,
             "journal metadata")
        need(token not in nonces and q["box_digest"] not in boxes, "reused challenge or box")
        nonces.add(token)
        boxes.add(q["box_digest"])
        out.append(dict(session=commitment("session", sid), n=n, lot=lot, request_sha256=sha(raw),
                        deadline=deadline, state=state, seq=sequence, reason=reason))
    need(len(out) == 4, "journal size")
    return out


def redact(reply):
    """Collector-side projection of a parsed C2 reply. Never retain the wrapping material."""
    wrapped = "wrapped" in reply
    fields(reply, "id verdict delivered" + (" wrapped" if wrapped else ""), "reply fields")
    if wrapped:
        need(type(reply["wrapped"]) is str and reply["wrapped"], "empty wrapping")
    return dict(id=reply["id"], verdict=copy.deepcopy(reply["verdict"]), delivered=reply["delivered"],
                wrapped=wrapped, broker_sha256=digest(reply))


def prepare(*, notes, sql, reserved, request_bytes, response, begin, continuation, batch, closed):
    """Package detached views. response and continuation must already have redacted replies."""
    fields(response, "reply start_ns end_ns utc_ns", "003.reply")
    fields(continuation, "request_sha256 reply spent_ns", "reply-04")
    fields(batch, "data spent_ns finished_ns", "batch-04")
    need(continuation["request_sha256"] == sha(request_bytes) and
         canonical(response["reply"]) == canonical(continuation["reply"]), "transaction reply mismatch")
    need(number(batch["spent_ns"]) >= number(continuation["spent_ns"]) >=
         number(response["end_ns"]) - number(response["start_ns"]) > 0, "release interval")
    return copy.deepcopy(dict(notes=notes, journal=sql, reserved=reserved, response=response,
                              begin=begin, continuation=continuation, batch=batch, closed=closed))


def proof_binding(base, trace):
    """Commit this join to externally replayed inputs. Pin independently of the projection."""
    return digest(dict(subject=digest(base["context"]), slot=base["slot"], reservation=base["reservation"],
                       sources=base["sources"], premises=base["premises"], post_T=base["post_T"],
                       conditions=base["conditions"], trace_sha256=digest(trace)))


def _records(rows, base, qid, delivered, v):
    need(type(rows) is list and len(rows) == 4 and len(base["batches"]) == 3, "journal size")
    for i, item in enumerate(rows, 1):
        fields(item, "session n lot request_sha256 deadline state seq reason", "SQL projection")
        need(item["session"] == base["context"]["session"] and number(item["lot"]) == number(item["n"]) == i,
             "journal subject")
        number(item["deadline"])
        if i < 4:
            prior = base["batches"][i-1]
            need(item["state"] == "delivered" and item["reason"] == prior["reason"] == "grant" and
                 pin(item["request_sha256"]) == prior["request_sha256"] and
                 number(item["seq"]) == prior["report_sequence"], "prior receipt")
        else:
            need(item["state"] == ("delivered" if delivered else "denied") and
                 item["reason"] == v["reason"] and item["request_sha256"] == qid and
                 number(item["seq"]) == number(v["report_sequence"]), "fourth journal entry")
    need(len({r["request_sha256"] for r in rows}) == 4, "request reuse")


def _observations(notes, base, response, qid, deadline):
    reply, tip, ctx = response["reply"], base["post_T"], base["context"]
    expect = ["snapshot", "native", "assess"] + (["snapshot"] if reply["delivered"] else [])
    need([o["event"] for o in notes] == expect, "missing or ambiguous assessment")
    native, event = notes[1:3]
    fields(event, "event decision_time_s mono_ns request_sha256 native_tip verifier_sha256 "
           "verdict_sha256 enrollment_sha256 active uid status validity", "assessment")
    t, mono = number(event["decision_time_s"]), number(event["mono_ns"])
    need(number(response["start_ns"]) <= mono < number(response["end_ns"]) and mono < deadline,
         "unbound or expired challenge")
    v = reply["verdict"]
    verifier = {k: v[k] for k in ("signature_verified", "valid", "authorized_and_compliant", "failed")}
    need(event["request_sha256"] == qid and event["native_tip"] == pin(tip["sha256"]) and
         event["verdict_sha256"] == digest(v) and event["verifier_sha256"] == digest(verifier),
         "decision attribution")
    need(event["uid"] == ctx["uid"] and event["active"] is True, "D identity")
    fields(native, "event stdout_sha256 valid authorized_and_compliant checks", "native verifier")
    pin(native["stdout_sha256"])
    checks = {}
    for c in native["checks"]:
        fields(c, "name passed", "native check")
        need(c["name"] not in checks and type(c["passed"]) is bool, "ambiguous native check")
        checks[c["name"]] = c["passed"]
    need(native["valid"] is v["valid"] is True and
         native["authorized_and_compliant"] is v["authorized_and_compliant"] and
         v["failed"] == [k for k, passed in checks.items() if not passed] == [] and
         all(checks.get(name) is True for name in ("observation-completeness", "monitor-heartbeat-fresh",
             "signature", "authorization-currency", "decision-hash", "policy-hash", "policy-generation")),
         "unverified signed loss counters, heartbeat or policy")
    for snap in notes[::3]:
        fields(snap, "event checked expires enrollment policy tip recipient platform allocation certificate "
               "derivation identity continuous_chain enforce active", "live snapshot")
        need(all(snap[k] is True for k in ("platform", "allocation", "certificate", "derivation",
             "identity", "continuous_chain", "enforce", "active")), "missing prerequisite")
        need(pin(snap["enrollment"]) == pin(event["enrollment_sha256"]) and
             snap["tip"] == event["native_tip"] and snap["recipient"] == ctx["recipient"] and
             pin(snap["policy"]) == notes[0]["policy"] and
             number(snap["checked"]) <= t < number(snap["expires"]) and t - snap["checked"] <= 15,
             "snapshot scope or validity")
    s = event["status"]
    # The CRD omits zero loss counters. The pinned verifier explicitly checks BOTH
    # signed values in observation-completeness, even when absent from the API.
    needed = set(("evidenceSequence authorizationState conformance decisionHash policyHash "
                  "trustBinding policyGeneration cgroupID lastHeartbeat").split())
    need(needed <= set(s) <= needed | {"lossUnknown", "eventsDroppedSinceLastEvidence"}, "T status")
    need(tip["lossUnknown"] is False and canonical(tip["eventsDroppedSinceLastEvidence"]) == b"0",
         "loss disagreement")
    need(s["decisionHash"] == ctx["decision_hash"] and s["policyHash"] == ctx["policy_hash"] and
         s["trustBinding"] == ctx["binding_hash"] and number(s["policyGeneration"]) == ctx["generation"] and
         s["cgroupID"] == str(number(ctx["leaf"])) and
         number(s["evidenceSequence"]) == number(tip["sequence"]) == v["report_sequence"], "T identity")
    for key in ("authorizationState", "conformance", "lossUnknown", "eventsDroppedSinceLastEvidence"):
        need(key not in s or canonical(s[key]) == canonical(tip[key]), "T status drift")
    for key in ("valid", "authorized_and_compliant", "signature_verified"):
        need(type(v[key]) is bool and v[key] is tip[key], "T verifier drift")
    fields(event["validity"], "issuedAt expiresAt", "T signature validity")
    need(0 <= t - sec(s["lastHeartbeat"]) <= 15 and
         0 <= t - sec(event["validity"]["issuedAt"]) <= 15 and
         t <= sec(event["validity"]["expiresAt"]), "T freshness at evaluation")
    return t


def _project(base, trace, request_bytes, pinned_evaluator, pinned_binding):
    fields(trace, "notes journal reserved response begin continuation batch closed", "trace")
    need(not {"broker", "receipt", "counterfactual"}.intersection(base), "preexisting verdict")
    need(pin(base["sources"]["broker_journal"]) == digest(trace) and
         pin(pinned_binding) == proof_binding(base, trace), "external binding")
    need(set(base["premises"]) == PREMISES and all(v is True for v in base["premises"].values()),
         "unverified prerequisite")
    subject = digest(base["context"])
    need(base["conditions"]["D_verified_subject"] == base["conditions"]["platform_verified_subject"] ==
         base["post_T"]["subject"] == subject and
         all(base["conditions"][k] is True for k in ("transcript_replay", "signature_replay")),
         "unverified private replay")
    q = request(request_bytes, 4)
    qid = sha(request_bytes)
    need(commitment("session", q["session"]) == base["context"]["session"], "foreign session")
    prepare(notes=trace["notes"], sql=trace["journal"], request_bytes=request_bytes,
            **{k:trace[k] for k in ("reserved","response","begin","continuation","batch","closed")})
    reserved, begin, response = trace["reserved"], trace["begin"], trace["response"]
    fields(reserved, "lot arm utc_ns native_tip profile", "003.reserved")
    fields(begin, "row native_tip utc_ns", "begin-04")
    pin(reserved["profile"])
    need(canonical(begin["row"]) == canonical(dict(lot=4, arm="guard")) and
         number(reserved["lot"]) == 4 and reserved["arm"] == "guard" and
         reserved["native_tip"] == base["post_T"]["sha256"] and
         number(begin["native_tip"]) == base["post_T"]["sequence"], "reservation or tip mismatch")
    reply = response["reply"]
    fields(reply, "id verdict delivered wrapped broker_sha256", "redacted reply")
    v, delivered = reply["verdict"], reply["delivered"]
    fields(v, "valid authorized_and_compliant signature_verified reason report_sequence failed "
           "same_request_without_T_would_pass", "C2 verdict")
    need(reply["id"] == qid and type(delivered) is bool and reply["wrapped"] is delivered and
         type(v["same_request_without_T_would_pass"]) is bool and type(v["failed"]) is list,
         "reply identity or delivery")
    if not delivered:
        need(reply["broker_sha256"] == digest(dict(id=qid, verdict=v, delivered=False)), "denial digest")
    _records(trace["journal"], base, qid, delivered, v)
    last = trace["journal"][-1]
    at = _observations(trace["notes"], base, response, qid, last["deadline"])
    start = number(reserved["utc_ns"])
    end = number(response["utc_ns"])
    need(number(begin["utc_ns"]) <= start <= end <= number(trace["batch"]["finished_ns"]) and
         start // 10**9 <= at <= end // 10**9, "decision outside UTC bounds")
    receipt, closed = trace["batch"]["data"], trace["closed"]
    fields(receipt, "event id arm lot sequence broker_delivered broker_sha256 verdict payload_received "
           "decrypted outputs worker_ns", "signed receipt")
    fields(closed, "event processed chain refused", "signed close")
    pin(closed["chain"])
    number(receipt["worker_ns"])
    need(receipt["event"] == "denial-receipt" and receipt["id"] == qid and receipt["arm"] == q["arm"] and
         number(receipt["lot"]) == number(receipt["sequence"]) == 4 and
         receipt["broker_delivered"] is delivered and receipt["broker_sha256"] == pin(reply["broker_sha256"]) and
         canonical(receipt["verdict"]) == canonical(v) and type(receipt["outputs"]) is list and
         closed["event"] == "closed" and number(closed["processed"]) == 4 and closed["refused"] is (not delivered),
         "receipt or closure drift")
    row = copy.deepcopy(base)
    row["broker"] = dict(request_sha256=qid, id=reply["id"], receipt_id=receipt["id"], subject=subject,
                         lot=q["lot"], sequence=q["sequence"], arm=q["arm"], received=True,
                         start_ns=response["start_ns"], end_ns=response["end_ns"], decision_time_s=at,
                         native_tip=reserved["native_tip"], delivered=delivered, wrapped=reply["wrapped"],
                         state=last["state"], **{key: value for key, value in v.items() if key != "failed"})
    row["receipt"] = dict(id=receipt["id"], lot=receipt["lot"], broker_delivered=receipt["broker_delivered"],
                          payload_received=receipt["payload_received"], decrypted=receipt["decrypted"],
                          outputs=len(receipt["outputs"]), closed=closed["event"] == "closed",
                          processed=closed["processed"])
    return enrich(row, request_bytes, pinned_evaluator)


def project(base, trace, request_bytes, *, pinned_evaluator, pinned_binding):
    """Return (row, with-T simulation). Run review.check.validate over the full inventory next."""
    try:
        return _project(base, trace, request_bytes, pinned_evaluator, pinned_binding)
    except (KeyError, TypeError, IndexError, AttributeError, OverflowError) as exc:
        raise ValueError("missing or malformed evidence") from exc
