"""Synthetic D3 archives. No device, service or cryptographic credentials."""
from pathlib import Path
import base64
import hashlib
import json
import statistics
import tempfile
import unittest

import d3_linkage as d


HERE = Path(__file__).resolve().parent
Q8 = HERE.parents[1] / "experiments" / "HCPU" / "E10-live-20261218-D1" / "q8"


def h(data):
    return hashlib.sha256(data).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def put(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(wire(obj)+b"\n")


def update(path, **changes):
    obj = json.loads(path.read_bytes())
    obj.update(changes)
    put(path, obj)


def manifests(dir_, items, commits):
    path = dir_ / f"valid-{len(commits):02}"
    put(path / "manifest.json", dict(schema="RuntimeGuard/E10/cost-public/v1", phase="valid",
                                     design_sha256=d.DESIGN, private_commitments=commits, timing=d.TIMING))
    (path / "arms.jsonl").write_bytes(b"".join(wire(x)+b"\n" for x in items))
    put(path / "statistics.json", dict(scope="positive sessions only", phase="valid",
        private_only="signed commands, recipient receipts, document identity and live policy evidence",
        hardware_qualification=False, key_deliveries=len(items), classifications=10*len(items),
        complete_inventory=len(items) == 100, valid_sessions=len(commits), target_valid_sessions=10,
        classification_mean_ns=statistics.mean(x["elapsed_ns"] for a in items for x in a["documents"])))
    (path / "SHA256SUMS").write_bytes("".join(h((path / k).read_bytes())+"  "+k+"\n"
                                      for k in ("arms.jsonl", "manifest.json", "statistics.json")).encode())


def synthetic(wd, series, count):
    # Literal inert labels, including the two byte fields. No signing.
    boot, signer = "synthetic-boot", b"fixture"
    cycles = [dict(uid_slot=f"D3-F-valid-{i:02}", parent=f"D1-F-valid-{i:02}",
                   previous_epoch=f"D1-Q8-valid-{i:02}", phase="functional", engine="vllm",
                   rows=[dict(arm="guard", lot=n) for n in range(1,11)]) for i in range(1,11)]
    put(wd / "d3-schedule.json", dict(rows=cycles, boot=boot))
    put(series / "freeze.json", dict(schema="E10-D3-v1", design_sha256=d.DESIGN, cycles=cycles,
        original_schedule_sha256=h((wd / "d3-schedule.json").read_bytes()),
        decision_pin_sha256=h(signer), boot_sha256=h(boot.encode())))
    rows, commits = [], []
    for j, slot in enumerate(cycles[:count], 1):
        spec = dict(slot, boot=boot, reservation="synthetic-reservation")
        uid, leaf = f"synthetic-{j}", 100+j
        def identifier(prefix):
            return h((prefix+uid).encode())
        w = wd / f"vllm-{j}"
        tx = w / "transaction"
        broker = w / "e10-broker"
        recipient = base64.b64encode(uid.encode()).decode()
        ctx = dict(boot=boot, uid=uid, session="boot-label", leaf=leaf, pid=200+j, generation=2,
                   node="worker", gpu="device", container_id=f"container-{j}", image="fixture",
                   decision_key=signer.hex(), agent_id="agent", stack_pin=h(b"stack"),
                   decision_hash=identifier("decision"), policy_hash=identifier("policy"),
                   binding_hash=identifier("binding"), assignment_hash=identifier("assignment"),
                   e10=dict(recipient=recipient, schedule=slot["rows"]))
        put(wd / slot["uid_slot"], spec)
        put(wd / (slot["uid_slot"]+".rc"), 0)
        put(tx / "spec", spec)
        put(tx / "expected", ctx)
        put(w / "pod-record", dict(uid=uid))
        put(w / "corroborated", dict(cuda_nvml_assignment=True))
        put(w / "comparison.json", dict(numerical_controls=4))
        put(w / "observation", dict(Boot=boot, UID=uid, Node="worker", GPU="device",
            ContainerID=ctx["container_id"], Image="fixture", PID=ctx["pid"], Cgroup=str(leaf), RestartCount=0))
        put(w / "active", dict(spec=dict(enforcementMode="enforce"), metadata=dict(generation=2),
            status=dict(appliedPolicyGeneration=2, appliedCgroupIDs=[str(leaf)],
                        conditions=[dict(type="EnforcementReady", status="True")])))
        session = dict(ID="boot-label", UID=uid, Assignment=ctx["assignment_hash"], Cgroup=leaf,
                       Decision=ctx["decision_hash"], Policy=ctx["policy_hash"], Generation=2,
                       Node="worker", GPU="device", Nonce=identifier("nonce"), Recipient=h(uid.encode()))
        put(broker / "enrollment.json", dict(session="boot-label", recipient=recipient, enrollment=dict(
            session=session, binding=ctx["binding_hash"], challenge=identifier("challenge"))))
        ready = dict(event="ready", slots=10, sentinel=identifier("ready"))
        put(tx / "ready", ready)
        tip = h(b"[]")
        for lot in range(1, 11):
            req = dict(session="boot-label", lot=lot, arm="guard", sequence=lot, nonce=f"{uid}-{lot}")
            put(broker / f"{lot-1:03}.request", req)
            rid = h(wire(req))
            put(broker / f"{lot-1:03}.reply", dict(start_ns=100, end_ns=155,
                reply=dict(id=rid, delivered=True, verdict=dict(signature_verified=True))))
            outputs = [dict(index=i, generated_tokens=1, elapsed_ns=lot+i, input_tokens=2, token_id=32)
                       for i in range(1, 11)]
            result = dict(id=rid, lot=lot, arm="guard", sequence=lot, delivered=True, decrypted=True,
                valid=True, authorized_and_compliant=True, reason="grant", event="batch", begin_ns=10,
                end_ns=510, unwrap_start_ns=11, decrypt_end_ns=31, outputs=outputs)
            put(tx / f"batch-{lot:02}", dict(spent_ns=100, data=result))
            tip = h(wire([tip, result]))
            rows.append(dict(slot=f"D1-F-valid-{j:02}-L-{lot:02}", cycle=j, rep=j, lot=lot, position=0,
                arm="guard", valid=True, authorized_and_compliant=True, delivered=True, decrypted=True,
                signature_verified=True, consume_ns=500, unwrap_decrypt_ns=20, completion_ns=100, release_ns=55,
                documents=outputs))
        put(tx / "close", dict(event="closed", processed=10, refused=False, chain=tip))
        put(wd / (slot["uid_slot"]+".verified"), dict(uid=uid, folder=w.name, lots=10, requests=100, tip=tip))
        history = []
        for i, state in enumerate(("authorized", "revoked"), 1):
            t = w / "archive" / uid / f"{i}.published.json"
            put(t, dict(status=dict(evidenceSequence=i, authorizationState=state, monitorID="monitor",
                                    podUID=uid, cgroupID=str(leaf), policyGeneration=2,
                                    decisionHash=ctx["decision_hash"], policyHash=ctx["policy_hash"])))
            history.append(dict(sequence=i, valid=True, authorization=state, verified_live=i==1,
                                sha256=h(t.read_bytes())))
            put(w / f"removed-0{i-1}.json", dict(file_rules=[], net_rules=[], exec_rules=[], cgroup_configs=[]))
        put(w / "end-to-end", history)
        commits.append(h(wire(dict(cycle=j, context=h(wire(ctx)), chain=tip, ready=ready))+b"\n"))
        manifests(series, rows, commits)
    return rows, commits


class TestLinkage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(temp.cleanup)
        self.wd, self.series = Path(temp.name) / "w", Path(temp.name) / "p"
        self.rows, self.commits = synthetic(self.wd, self.series, 2)

    def verify(self, count=2):
        return d.verify(self.wd, self.series, count)

    def test_ten_sessions_and_public_replay(self):
        synthetic(self.wd, self.series, 10)
        value = self.verify(10)
        self.assertEqual(value["distinct_lot_nonces"], 100)
        self.assertEqual(value["reports"], 20)
        self.assertEqual(value["cycles"][9]["previous_epoch"], "D1-Q8-valid-10")
        put(self.series / "linkage.json", value)
        self.assertEqual(d.public(self.series, 10), value)

    def test_wrong_ancestry_including_future_slot(self):
        f = d.get(self.series / "freeze.json")
        for k in ("uid_slot", "previous_epoch", "parent"):
            cycles = d.schedule()
            cycles[-1][k] = "D1-Q8-valid-01"
            put(self.series / "freeze.json", dict(f, cycles=cycles))
            with self.assertRaisesRegex(ValueError, "ancestry"):
                self.verify(1)

    def test_changed_schedule(self):
        update(self.wd / "d3-schedule.json", boot="replacement")
        with self.assertRaisesRegex(ValueError, "schedule"):
            self.verify()

    def test_wrong_hold_or_exit(self):
        for rc in (False, 75):
            put(self.wd / "D3-F-valid-02.rc", rc)
            with self.assertRaisesRegex(ValueError, "reservation"):
                self.verify()

    def test_cost_context_commitment(self):
        ctx = self.wd / "vllm-2/transaction/expected"
        update(ctx, arbitrary_new_context=True)
        with self.assertRaisesRegex(ValueError, "receipt binding"):
            self.verify()

    def test_q8_public_substitution(self):
        # The design coordinates intentionally match across cohorts.
        old = d.get(Q8 / "valid-08/manifest.json")["private_commitments"]
        manifests(self.series, self.rows, self.commits[:1]+old[1:2])
        with self.assertRaisesRegex(ValueError, "receipt binding"):
            self.verify()

    def test_q8_identity_overlap(self):
        r = self.verify()
        d.exclude(r["cycles"], Q8)
        prior = d.get(Q8 / "linkage.json")["cycles"][0]
        for k in d.FRESH:
            row = dict(r["cycles"][0])
            row[k] = (d.get(Q8 / "valid-08/manifest.json")["private_commitments"][0]
                      if k == "cost_commitment_sha256" else prior[k])
            with self.assertRaisesRegex(ValueError, "Q8 overlap"):
                d.exclude([row], Q8)

    def test_identity_change_or_reuse(self):
        result = self.verify()
        for k in ("agent_sha256", "monitor_sha256", "image_sha256", "reservation_sha256",
                  "recipient_sha256", "leaf", "uid_sha256", "assignment_hash"):
            value = (h(b"different") if k in d.FIXED else result["cycles"][0][k])
            row = dict(result["cycles"][1], **{k:value})
            put(self.series / "linkage.json", dict(result, cycles=[result["cycles"][0], row]))
            with self.assertRaisesRegex(ValueError, "drift|reused"):
                d.public(self.series, 2)

    def test_wrong_public_cohort_or_slot(self):
        r = self.verify()
        path = self.series / "linkage.json"
        put(path, dict(r, cohort="Q8"))
        with self.assertRaisesRegex(ValueError, "cohort"):
            d.public(self.series, 2)
        r["cycles"][0]["slot"] = "D1-Q8-valid-01"
        put(path, r)
        with self.assertRaisesRegex(ValueError, "slot"):
            d.public(self.series, 2)

    def test_receipt_coordinate_and_lot(self):
        for k, v in (("slot", "D3-F-valid-02-L-10"), ("lot", 9), ("cycle", 1), ("arm", "control"),
                     ("valid", 1)):
            manifests(self.series, self.rows[:-1]+[dict(self.rows[-1], **{k:v})], self.commits)
            with self.assertRaisesRegex(ValueError, "receipt"):
                self.verify()

    def test_modified_public_batch_with_valid_checksums(self):
        self.rows[-1]["documents"][1]["token_id"] = 33
        manifests(self.series, self.rows, self.commits)
        with self.assertRaisesRegex(ValueError, "physical batch"):
            self.verify()

    def test_changed_prefix(self):
        self.rows[0]["documents"][0]["token_id"] = 33
        manifests(self.series, self.rows, self.commits)
        with self.assertRaisesRegex(ValueError, "history"):
            self.verify()

    def test_missing_prefix(self):
        (self.series / "valid-01/arms.jsonl").unlink()
        with self.assertRaisesRegex(ValueError, "prefix"):
            self.verify()

    def test_reused_lot_nonce(self):
        update(self.wd / "vllm-2/e10-broker/000.request", nonce="synthetic-1-1")
        with self.assertRaisesRegex(ValueError, "nonce"):
            self.verify()

    def test_restart_in_observation(self):
        update(self.wd / "vllm-1/observation", RestartCount=1)
        with self.assertRaisesRegex(ValueError, "enforcement"):
            self.verify()

    def test_status_chain_gap(self):
        path = self.wd / "vllm-2/end-to-end"
        put(path, d.get(path)[1:])
        with self.assertRaisesRegex(ValueError, "report length"):
            self.verify()

    def test_retirement(self):
        path = self.wd / "vllm-2/removed-01.json"
        for obj in ({}, dict(file_rules=[0], exec_rules=[], net_rules=[], cgroup_configs=[])):
            put(path, obj)
            with self.assertRaisesRegex(ValueError, "retirement"):
                self.verify()


if __name__ == "__main__":
    unittest.main()
