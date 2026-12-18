"""Synthetic-only tests. Execute the exact pinned C2 functions with inert local doubles."""
import ast
import copy
from pathlib import Path
import sys
import types
import unittest

HERE = Path(__file__).resolve().parent
D12 = HERE.parents[1] / "E10-20261218-D12/network-next"
sys.path[:0] = [str(HERE.parent), str(D12), str(D12 / "review")]
from kbs import observer as o, adapter as a
from counterfactual import check_hash, canonical, sha
import test_check as fixture

SOURCE = fixture.c.DESIGN.parents[2] / "E10-vtpm-20261218-C2/broker.py"
ORIGINAL = SOURCE.read_text(encoding="utf-8")
UPDATED = o.instrument(ORIGINAL)
NOW = 1730000000


def invoke(source, q, snap, status, tip, en, result, why, active, *, called, recipient_bytes):
    wanted = {"validate_snapshot", "redeem_native", "decode"}
    tree = ast.parse(source)
    tree.body = [f for f in tree.body if isinstance(f, ast.FunctionDef) and f.name in wanted]
    def assess(s, r, t):
        called.append((s, r, t))
        return why
    names = ("observation-completeness", "monitor-heartbeat-fresh", "signature", "authorization-currency",
             "decision-hash", "policy-hash", "policy-generation")
    verified = dict(valid=result["valid"],authorized_and_compliant=result["authorized_and_compliant"],
                    checks=[dict(name=name,passed=True) for name in names])
    proc = types.SimpleNamespace(stdout=canonical(verified),returncode=0)
    ns = dict(_observe_fourth=o, time=types.SimpleNamespace(time=lambda: NOW, monotonic_ns=lambda: 85),
              check=a.need, sha=sha, digest=o.digest, raw=lambda b: b,
              reports=types.SimpleNamespace(strict=lambda r: status if r == tip else verified),
              validate_identity=lambda s, *unused: s,
              check_companion=lambda *unused: None, live_verdict=lambda *unused: ns["decode"](proc), assess=assess)
    exec(compile(tree, "synthetic-pinned-C2", "exec"), ns)
    return ns["redeem_native"](None,b"dummy policy",en,"dummy point",recipient_bytes,q,q,tip,None,None,
                               lambda: dict(snap,active=active))


def build(slot, grant=False, active=True):
    base = fixture.trial(slot)
    for k in ("broker", "receipt", "counterfactual"):
        del base[k]
    ctx = base["context"]
    sid = "synthetic-session"
    recipient = sha(b"recipient")
    # Use distinct dummy recipients when validating the ten-slot inventory.
    uid = slot+"-test"
    ctx.update(session=o.commitment("session",sid), uid=o.commitment("uid",uid),
               recipient=o.digest([slot,recipient]))
    recipient = ctx["recipient"]
    subject = o.digest(ctx)
    base["conditions"].update(platform_verified_subject=subject,D_verified_subject=subject)
    for row in [base["pre_T"],base["post_T"],base["network"],*base["batches"]]:
        row["subject"] = subject
    tip = canonical(["synthetic tip",slot])
    t = base["post_T"]
    t["sha256"] = sha(tip)
    status = dict(evidenceSequence=t["sequence"], authorizationState=t["authorizationState"],
                  conformance=t["conformance"], lossUnknown=False, eventsDroppedSinceLastEvidence=0,
                  decisionHash=ctx["decision_hash"], policyHash=ctx["policy_hash"], trustBinding=ctx["binding_hash"],
                  policyGeneration=ctx["generation"], cgroupID=str(ctx["leaf"]), podUID=uid,
                  lastHeartbeat=NOW-1, signature=dict(issuedAt=NOW-2,expiresAt=NOW+9))
    records = []
    for i in range(1,5):
        nonce = o.digest([slot,"nonce",i])
        q = dict(session=sid,sequence=i,lot=i,arm="guard",nonce=nonce,box_digest=o.digest([slot,"box",i]))
        raw = canonical(q)
        if i < 4:
            base["batches"][i-1]["request_sha256"] = sha(raw)
            records.append((sid,i,i,nonce,raw,100+i,"delivered",i,"grant"))
    en = dict(binding=ctx["binding_hash"],session=dict(Recipient=recipient))
    snap = dict(checked=NOW-1,expires=NOW+4,enrollment=o.digest(en),point="dummy point",
                policy=sha(b"dummy policy"),tip=sha(tip),recipient=recipient,platform=True,allocation=True,
                certificate=True,derivation=True,identity=True,continuous_chain=True,enforce=True)
    # Use a deterministic synthetic recipient digest.
    def go(source, history):
        recipient_bytes = canonical([slot,sha(b"recipient")])
        return invoke(source,q,snap,status,tip,en,result,"T.violation",active,called=history,
                      recipient_bytes=recipient_bytes)
    result = dict(valid=True,signature_verified=True,authorized_and_compliant=False,failed=[])
    h1, h2 = [], []
    original = go(ORIGINAL,h1)
    with o.capture() as notes:
        observed = go(UPDATED,h2)
        if grant:
            # Contradictory observed grant. Leave the observed T unchanged.
            o.snapshot(dict(snap,active=active))
    if original != observed or h1 != h2 or len(h1) != 1 or h1[0][-1] != NOW:
        raise AssertionError("C2 verdict or evaluation changed")
    records.append((sid,4,4,nonce,raw,108,"delivered" if grant else "denied",6,observed["reason"]))
    reply = dict(id=sha(raw),verdict=observed,delivered=grant)
    if grant:
        reply["wrapped"]="SYNTHETIC-PLACEHOLDER"
    receipt = dict(event="denial-receipt",id=sha(raw),arm="guard",lot=4,sequence=4,
                   broker_delivered=grant,broker_sha256=o.digest(reply),verdict=observed,
                   payload_received=False,decrypted=False,outputs=[],worker_ns=990010)
    view = a.prepare(notes=notes,sql=a.journal(records),request_bytes=raw,
                     reserved=dict(lot=4,arm="guard",utc_ns=NOW*10**9-1,native_tip=sha(tip),profile=o.digest("profile")),
                     response=dict(reply=a.redact(reply),start_ns=80,end_ns=90,utc_ns=NOW*10**9+2),
                     begin=dict(row=dict(arm="guard",lot=4),native_tip=6,utc_ns=NOW*10**9-2),
                     continuation=dict(request_sha256=sha(raw),reply=a.redact(reply),spent_ns=14),
                     batch=dict(data=receipt,spent_ns=18,finished_ns=NOW*10**9+3),
                     closed=dict(event="closed",processed=4,chain=o.digest(["chain",slot]),refused=not grant))
    return base,view,raw


def project(base, trace, raw):
    # Synthetic fixture writer computes fresh pins so structural tests reach the actual joins.
    base["sources"]["broker_journal"] = o.digest(trace)
    return a.project(base,trace,raw,pinned_evaluator=check_hash(),pinned_binding=a.proof_binding(base,trace))


class Adapter(unittest.TestCase):
    def setUp(self):
        self.base,self.trace,self.raw=build(fixture.c.IDS[0])

    def test_inventory(self):
        f=fixture.Review()
        f.setUp()
        for slot in f.rows:
            row,replay=project(*build(slot))
            f.rows[slot]=row
            self.assertFalse(replay["would_grant"])
            self.assertTrue(row["counterfactual"]["would_grant"])
            self.assertEqual(NOW,row["broker"]["decision_time_s"])
            self.assertEqual(o.digest(dict(id=sha(build(slot)[2]),verdict=self.trace["response"]["reply"]["verdict"],
                                          delivered=False)),build(slot)[1]["batch"]["data"]["broker_sha256"])
        report=f.run_review()
        self.assertEqual((10,10),(report["complete_projections"],report["expected_chains"]))
        self.assertFalse(report["independently_hardware_validated"])

    def test_grant_preserved(self):
        base,trace,raw=build(fixture.c.IDS[0],True)
        row,replay=project(base,trace,raw)
        self.assertTrue(row["broker"]["delivered"])
        self.assertFalse(replay["would_grant"])
        self.assertNotIn(b"SYNTHETIC-PLACEHOLDER",canonical([trace,row]))
        self.assertFalse(fixture.c.trial(row,row["slot"],row["reservation"],fixture.PINS)[2])

    def test_no_reason_inference(self):
        self.trace["notes"].clear()
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw)

    def test_unverified_premises(self):
        for name in fixture.c.PREMISES:
            with self.subTest(name=name):
                base=copy.deepcopy(self.base)
                base["premises"].pop(name)
                self.assertRaises(ValueError,project,base,self.trace,self.raw)

    def test_refuse_inactive_D(self):
        self.assertRaises(ValueError,project,*build(fixture.c.IDS[0],active=False))

    def test_disagreeing_pins(self):
        self.assertRaises(ValueError,a.project,self.base,self.trace,self.raw,
                          pinned_binding=o.digest("unrelated"),pinned_evaluator=check_hash())
        self.base["sources"]["broker_journal"]=o.digest(self.trace)
        bound=a.proof_binding(self.base,self.trace)
        self.assertRaises(ValueError,a.project,self.base,self.trace,self.raw,
                          pinned_binding=bound,pinned_evaluator=o.digest("different evaluator"))
        self.base["sources"]["receipts"]=o.digest("substitution")
        self.assertRaises(ValueError,a.project,self.base,self.trace,self.raw,
                          pinned_binding=bound,pinned_evaluator=check_hash())

    def test_timestamp(self):
        for field,value in (("decision_time_s",NOW+1),("mono_ns",91),("mono_ns",79),("decision_time_s",True)):
            with self.subTest(field=field,value=value):
                t=copy.deepcopy(self.trace)
                t["notes"][2][field]=value
                self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_missing_status(self):
        for k in ("lastHeartbeat","conformance"):
            t=copy.deepcopy(self.trace)
            t["notes"][2]["status"].pop(k)
            self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_signed_zeroes_omitted(self):
        for k in ("eventsDroppedSinceLastEvidence","lossUnknown"):
            self.trace["notes"][2]["status"].pop(k)
        project(self.base,self.trace,self.raw)
        checks=self.trace["notes"][1]["checks"]
        checks[0]["passed"]=False
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw)
        checks.pop(0)
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw)

    def test_counter_conflict(self):
        for key,value in (("lossUnknown",True),("eventsDroppedSinceLastEvidence",1),("cgroupID",601)):
            t=copy.deepcopy(self.trace)
            t["notes"][2]["status"][key]=value
            self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_heartbeat_boundary(self):
        self.trace["notes"][2]["status"]["lastHeartbeat"]=NOW-15
        project(self.base,self.trace,self.raw)
        self.trace["notes"][2]["status"]["lastHeartbeat"]=NOW-16
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw)

    def test_unbound_assessment(self):
        for mutate in (lambda t:t["notes"].append(t["notes"][0]),
                       lambda t:t["notes"][2].update(verdict_sha256=o.digest("other")),
                       lambda t:t["notes"][0].update(platform=False),
                       lambda t:t["notes"][0].update(expires=NOW),
                       lambda t:t["notes"][2].update(native_tip=o.digest("different")),
                       lambda t:t["notes"][2]["status"].update(cgroupID=1),
                       lambda t:t["notes"][2]["status"].update(policyGeneration=2),
                       lambda t:t["notes"][2]["validity"].update(expiresAt=NOW-1)):
            t=copy.deepcopy(self.trace)
            mutate(t)
            self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_journal(self):
        for mutate in (lambda t:t["journal"].pop(),
                       lambda t:t["journal"][3].update(state="received"),
                       lambda t:t["journal"][3].update(deadline=85),
                       lambda t:t["journal"][0].update(state="denied"),
                       lambda t:t["journal"][3].update(seq=8),
                       lambda t:t["journal"][3].update(request_sha256=o.digest("other"))):
            t=copy.deepcopy(self.trace)
            mutate(t)
            self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_correlated_receipts(self):
        for mutate in (lambda t:t["continuation"].update(request_sha256=o.digest("other")),
                       lambda t:t["continuation"]["reply"].update(delivered=True),
                       lambda t:t["batch"]["data"].update(broker_sha256=o.digest("other")),
                       lambda t:t["batch"]["data"].update(broker_delivered=True),
                       lambda t:t["closed"].update(processed=3),
                       lambda t:t["reserved"].update(native_tip=o.digest("other"))):
            t=copy.deepcopy(self.trace)
            mutate(t)
            self.assertRaises(ValueError,project,self.base,t,self.raw)

    def test_challenge_bytes(self):
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw+b" ")
        self.assertRaises(ValueError,project,self.base,self.trace,self.raw.replace(b"guard",b"other"))

    def test_source_drift(self):
        self.assertRaises(ValueError,o.instrument,ORIGINAL+"\n")
        self.assertRaises(ValueError,o.instrument,UPDATED)
        self.assertEqual(SOURCE.read_text(encoding="utf-8"),ORIGINAL)

    def test_scope(self):
        with o.capture() as scoped:
            o.snapshot({})
            self.assertEqual(scoped,[dict(event="observation_failed")])
            with self.assertRaises(ValueError):
                with o.capture():
                    pass
        o.snapshot({})
        self.assertEqual(len(scoped),1)


if __name__=="__main__":
    unittest.main()
