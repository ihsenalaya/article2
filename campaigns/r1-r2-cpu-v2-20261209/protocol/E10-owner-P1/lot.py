"""Positive P1 one-lot adapter to the D10 guarded application and C2 KBS.

The external owner binds one slot before calling the D10 positive controller.
The existing C2 broker makes exactly one live request for lot 1. No control
arm, network stimulus, alternate delivery path or cached key is introduced.
Every plaintext document, signed frame and wrapped key remains private.
"""
from pathlib import Path
import os
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from attestation import dec, need, obj, raw, sha, wire

LEGACY_VERIFIER = "63294ae75a9f3848aa87acaed6402611711c1614f3b20b2c20f0fdc181fb4a47"
P1_VERIFIER = "289b94b03d1e6d412be228f64f118a578556c5ffc4b555aea402a6ad586e18ca"
SCHEDULE = [{"arm": "guard", "lot": 1}]
PRODUCT = {32: "Credit card", 33: "Credit reporting or other personal consumer reports",
           34: "Student loan"}


def plan(slot):
    need(type(slot) is str and slot not in ("", ".", "..") and Path(slot).name == slot)
    return dict(uid_slot=slot, phase="functional", rows=[dict(SCHEDULE[0])], engine="vllm")


def _spec(spec, slot):
    need(all(spec[k] == v for k, v in plan(slot).items()))
    need("variant" not in spec and "witness" not in spec)


def _verifier(path):
    path = Path(path).absolute()
    need(path.is_file() and os.access(path, os.X_OK) and sha(path.read_bytes()) == P1_VERIFIER)
    return path


def _frames(t, slot, public32, ctx_digest, guest):
    context = obj(t/"expected")
    config = context["e10"]
    _spec(obj(t/"spec"), slot)
    need(config["schedule"] == SCHEDULE and set(config) == {"recipient", "schedule", "deadline"})
    need(guest.sha(context) == ctx_digest and raw(t/"verifier-pub") == public32)
    need(obj(t/"enrolled") == dict(recipient=config["recipient"], session=context["session"],
                                   uid=context["uid"]))
    signer = Ed25519PublicKey.from_public_bytes(public32)
    recipient = guest.verify_key(config)
    tx = ["tx-" + guest.file_name(ctx_digest, i) for i in range(1, 4)]
    rx = [f"rx-{i:04d}" for i in range(4)]
    for prefix, expected in (("tx-", tx), ("rx-", rx), ("begin-", ["begin-01"]),
                             ("batch-", ["batch-01"])):
        need({p.name for p in t.glob(prefix+"*")} == set(expected))
    commands, responses = [], []
    for i, name in enumerate(rx):
        command_id = None
        if i:
            frame = guest.readwire(raw(t/tx[i-1]))
            need(set(frame) == {"body", "signature"})
            cmd = frame["body"]
            signer.verify(guest.un64(frame["signature"]), guest.COMMAND + guest.wire(cmd))
            need(cmd["context"] == ctx_digest and cmd["index"] == i)
            need(0 < cmd["issued"] < config["deadline"])
            command_id = guest.sha(cmd)
            commands.append(cmd["data"])
        responses.append(guest.decode_response(raw(t/name), recipient, ctx_digest, i, command_id))
    prove, deliver, close = commands
    ready, proof, batch, closed = responses
    need(ready == obj(t/"ready") and ready["event"] == "ready" and ready["slots"] == 1)
    need(prove["op"] == "prove" and close == {"op": "close"})
    q = prove["request"]
    guest.challenge(q, context, SCHEDULE[0])
    need(q["sequence"] == 1 and proof["event"] == "proof" and proof["id"] == guest.sha(q))
    need(deliver["op"] == "deliver" and deliver["request"] == q)
    reply, box = deliver["reply"], deliver["box"]
    need(reply["id"] == proof["id"] == batch["id"] and guest.sha(box) == q["box_digest"])
    need(reply["delivered"] is True and len(guest.un64(reply["wrapped"])) == 384)
    verdict = reply["verdict"]
    need(verdict["signature_verified"] is True and verdict["failed"] == [] and
         verdict["same_request_without_T_would_pass"] is False)
    need(batch["event"] == "batch" and batch == obj(t/"batch-01")["data"])
    need(batch["reason"] == verdict["reason"] == "grant")
    need(batch["decrypted"] is batch["delivered"] is True)
    need(all(batch[k] is verdict[k] is True for k in ("valid", "authorized_and_compliant")))
    need(all(batch[k] == q[k] for k in ("lot", "arm", "sequence")))
    need(0 < batch["begin_ns"] <= batch["unwrap_start_ns"] <= batch["decrypt_end_ns"] <= batch["end_ns"])
    need(closed == obj(t/"close") == dict(chain=guest.sha([guest.sha([]), batch]),
         event="closed", processed=1, refused=False))
    return context, ready, proof, batch, deliver


def _native(w, c2, ctx, enrolled, q, tip, host, pop, verdict):
    session = enrolled["session"]
    need(all(ctx[k] == session[j] for k, j in (("session", "ID"), ("uid", "UID"), ("node", "Node"),
         ("generation", "Generation"), ("assignment_hash", "Assignment"),
         ("decision_hash", "Decision"), ("policy_hash", "Policy"))))
    need(ctx["binding_hash"] == enrolled["binding"] and ctx["attestation_hash"] == enrolled["evidence"])
    need(str(ctx["leaf"]) == session["Cgroup"])
    seq = tip["tip"]
    need(host["input"] == dict(ReportSequence=seq, Request=q) and seq == verdict["report_sequence"])
    report, = (w/"archive").glob(f"*/{seq:020}.published.json")
    signed = raw(report)
    need(sha(signed) == tip["sha"] == host["answer"]["native_sha256"])
    receipt = obj(report.with_name(f"{seq:020}.verified"))
    need(receipt["raw"] == tip["sha"] and receipt["valid"] is receipt["authorized_and_compliant"] is True)
    checks = receipt["checks"]
    need(all(item["passed"] is True for item in checks))
    need({"signature", "gpu-policy-material", "gpu-freshness", "policy-hash",
          "tpm-profile", "decision-hash", "policy-generation"} <= {item["name"] for item in checks})
    status = c2.validate_identity(obj(report), session, enrolled["binding"])
    need(status["evidenceSequence"] == seq and status["authorizationState"] == "authorized" and
         status["conformance"] == "conform" and status.get("lossUnknown", False) is False and
         status.get("eventsDroppedSinceLastEvidence", 0) == 0)
    # The TPM point must come from the enrolled public area. The platform
    # verifier independently checks its certification and every native T.
    area = dec(obj(w/"bundle")["TPM"]["Public"])
    need("000b" + sha(area) == session["KeyName"])
    point = b"\x04" + area[-66:-34] + area[-32:]
    need(point.hex() == obj(w/"e10-broker/enrollment.json")["point"])
    c2.check_companion(enrolled, point.hex(), ctx["e10"]["recipient"], q, q, signed,
                       host["answer"]["signature"], pop)


def _journal(db, c2, enrolled, q, sequence):
    need(db.is_file() and db.resolve() == db.absolute())
    connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    try:
        need(connection.execute("PRAGMA quick_check").fetchall() == [("ok",)])
        need(connection.execute("SELECT sid,challenge,context FROM session").fetchall() ==
             [(q["session"], enrolled["challenge"], c2.digest(enrolled))])
        need(connection.execute("SELECT sid,n,lot,token,q,state,seq,reason FROM request").fetchall() ==
             [(q["session"], 1, 1, q["nonce"], c2.canon(q), "delivered", sequence, "grant")])
    finally:
        connection.close()


def review(w, slot, public32, ctx_digest, delivery):
    """Check original private files independently of the channel's counters."""
    w = Path(w).absolute()
    t, b = w/"transaction", w/"e10-broker"
    guest, c2 = delivery.e10_channel.w, delivery.live_gate.c2
    ctx, ready, proof, batch, sent = _frames(t, slot, public32, ctx_digest, guest)
    q, reply, box = sent["request"], sent["reply"], sent["box"]
    enrollment = obj(b/"enrollment.json")
    need(enrollment["session"] == ctx["session"] and enrollment["recipient"] == ctx["e10"]["recipient"])
    need(enrollment["signer"] == delivery.e10_broker.SIGNER)
    need(obj(b/"schedule.json") == dict(plan=ctx["e10"], rows=SCHEDULE))
    need(not (b/"control-encrypted.json").exists())
    for suffix in ("reserved", "request", "possession", "reply"):
        need([p.name for p in b.glob("*."+suffix)] == ["000."+suffix])
    need([p.name for p in b.glob("host-*.json")] == ["host-000.json"])
    need(obj(b/"000.request") == q and obj(b/"000.reply")["reply"] == reply)
    need(obj(b/"000.possession") == {"signature": proof["pop"]})
    need(obj(b/"guard-encrypted.json")["1"] == box)
    tip, reserved, host = obj(t/"begin-01"), obj(b/"000.reserved"), obj(b/"host-000.json")
    need(tip["row"] == SCHEDULE[0] and tip["sha"] == reserved["native_tip"])
    need(reserved["profile"] == host["profile"] and reserved["arm"] == "guard" and reserved["lot"] == 1)
    need(any(sha(raw(path)) == host["profile"] for path in b.glob("profile-*.json")))
    en = enrollment["enrollment"]
    _native(w, c2, ctx, en, q, tip, host, proof["pop"], reply["verdict"])
    _journal(b/"requests.sqlite3", c2, en, q, tip["tip"])
    records = delivery.e10_broker._load(os.environ["RG_E10_CACHE"])
    need(enrollment["corpus"] == c2.digest([r["id"] for r in records]))
    ids = [r["id"] for r in records[:10]]
    need(len(ids) == len(set(ids)) == 10 and box["aad"] == {"batch": 1, "ids": ids})
    outputs = batch["outputs"]
    need([r["id"] for r in outputs] == ids)
    for row in outputs:
        need(0 < row["input_tokens"] < 4096 and row["generated_tokens"] == 1)
        need(row["elapsed_ns"] > 0 and PRODUCT[row["token_id"]] == row["product"])
    return dict(slot=slot, commands=3, responses=4, guarded_deliveries=1, decrypted=1,
                classifications=10, outputs_sha256=guest.sha(outputs), context_sha256=ctx_digest,
                verifier_public_sha256=sha(public32), request_sha256=guest.sha(q),
                batch_sha256=guest.sha(batch), sentinel_sha256=ready["sentinel"],
                report_sha256=tip["sha"], report_sequence=tip["tip"], binding_sha256=en["binding"])


def finalize(w, slot, public32, ctx_digest, delivery):
    """Call after D10 has archived the verified engine result and device sample."""
    w = Path(w).absolute()
    receipt = review(w, slot, public32, ctx_digest, delivery)
    need(receipt == obj(w/"transaction/receipt-review"))
    result = obj(w/"result")
    need(result["engine"] == "vllm" and result["cuda_sentinel"] is result["finite"] is True)
    need(delivery.e10_channel.w.sha(result) == receipt["sentinel_sha256"])
    need(obj(w/"device-sampled")["digest"] == sha(raw(w/"result")))
    return dict(receipt, engine="vllm", result_sha256=sha(raw(w/"result")))


def confirm(cycle, result_dict):
    """Match the signed ready frame to the D10 numerical sentinel."""
    need(cycle.channel.closed and not cycle.channel.refused and cycle.channel.position == 1)
    cycle.channel.confirm_result(result_dict)
    need(result_dict["engine"] == "vllm" and result_dict["cuda_sentinel"] is result_dict["finite"] is True)
    need(sha(wire(result_dict, canon=True)) == obj(cycle.root/"receipt-review")["sentinel_sha256"])


def install(delivery, slot, *, verifier, verifier_sha256=P1_VERIFIER):
    """Scope the D10 positive cycle and C2's two v1 binary pins to this P1 build.

    Supply a private P1 clone of ctrl/bin/verify-evidence. The old executable
    cannot recompute the P1 material hash. No old binary or file is modified.
    The digest is fixed in source, never supplied dynamically by the Pod.
    """
    plan(slot)
    need(verifier_sha256 == P1_VERIFIER)
    verifier = _verifier(verifier)
    original = delivery.Cycle
    c2 = delivery.live_gate.c2
    scope = c2.live_verdict.__globals__
    need(c2.PIN == scope["PIN"] == LEGACY_VERIFIER and not getattr(original, "_p1", False))
    need(delivery.e10_broker.c2 is c2)

    class SingleLot(original):
        _p1 = True

        def __init__(self, a, w, record, pins, public, o):
            need(os.environ["RG_E10_CYCLE"] == slot)
            need(_verifier(a.ctrl/"bin/verify-evidence").resolve() == verifier.resolve())
            _spec(a.local(a.d/slot), slot)
            super().__init__(a, w, record, pins, public, o)
            self.p1_reviewed = False

        def configure(self, ctx):
            _spec(self.plan, slot)
            super().configure(ctx)
            need(self.channel.rows == SCHEDULE and self.channel.position == 0)

        def handle(self, logs, x, report, last, attested):
            need(c2.PIN == scope["PIN"] == P1_VERIFIER)
            need(self.channel.rows == SCHEDULE)
            super().handle(logs, x, report, last, attested)
            if self.channel.closed and not self.p1_reviewed:
                receipt = review(self.w, slot, self.public.public_key().public_bytes_raw(),
                                 self.channel.ctx, delivery)
                delivery.keep(self.root/"receipt-review", receipt)
                self.p1_reviewed = True

    c2.PIN = scope["PIN"] = P1_VERIFIER
    delivery.Cycle = SingleLot

    def undo():
        need(delivery.Cycle is SingleLot and c2.PIN == scope["PIN"] == P1_VERIFIER)
        delivery.Cycle = original
        c2.PIN = scope["PIN"] = LEGACY_VERIFIER
    return undo
