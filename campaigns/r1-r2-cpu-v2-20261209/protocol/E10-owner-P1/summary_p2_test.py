"""Synthetic-only unit tests. No real machine, trial, key, credential or delivery."""
import copy
import hashlib
import unittest

import summary_p2 as s


def h(label):
    return hashlib.sha256(("synthetic fixture only/" + label).encode()).hexdigest()


REFS = {"vm_pcr_sha256": h("fixed-vm"), "gpu_ueid_sha256": h("fixed-gpu")}


def fixture(case):
    """Build a fictitious in-memory record shaped like replay_unit.replay."""
    def fake(label):
        return h(str(case) + "/" + label)

    pos = case < 4
    ident = "r-" + fake("request")[:32]
    profile = "control" if case == 2 else "enriched"
    req = dict(profile=profile, require_vm=True, require_gpu=True, max_age_seconds=50)
    if case != 2:
        req.update(REFS)
        if case in (4,5):
            k = "vm_pcr_sha256" if case==4 else "gpu_ueid_sha256"
            req[k] = hashlib.sha256(f"R2.14/alternative/v1/{k}/{req[k]}".encode()).hexdigest()
    rule = dict(subject="model-owner", constraints=req, workload=s.load((s.HERE/"workload.json").read_bytes()))
    revision = s.digest(dict(rego=s.REGO, data=rule))
    body = dict(allow=True, requirements=req, decision_id=ident, policy_revision=revision)
    opa = dict(allow=True, decision_id=ident, rego_revision=revision, rego_sha256=s.REGO,
               input_sha256=fake("input"), response_sha256=s.digest(body))
    presented = {6:["vm"],7:["gpu"]}.get(case,["gpu","vm"])

    def comp(name):
        if name not in presented:
            return dict(state="absent")
        return dict(state="valid", evidenceSHA256=fake(name), referenceSHA256=h("fixed-"+name))

    names = ("observation pod-record hook pin policy tpm token permit verifier markers.json execution.json "
             "observer/attached.json observer/ready.json observer/result.json observer/events.jsonl").split()
    if pos:
        names += ["active","owner-launch/host.json","owner-launch/client.json"]
        for stage in s.STAGES:
            for part in ("request","receipt","reply"):
                names.append(f"owner-launch/{stage}.{part}.json")
        load = dict(key_releases=1,inference_outputs=10,outputs_sha256=h("same deterministic outputs"),
                    t_sha256=fake("t"),cuda_nvml_assignment=True)
    else:
        names += ["owner-refused","owner-boundary.json","signed-denial.json",
                  "terminal-request.json","terminal-ack.json"]
        load = dict(key_releases=0,inference_outputs=0,denial_sha256=fake("signed-denial.json"))
    table = ["observation","map-pins","removed-00.json","removed-01.json","sample-10","sample-20"]
    table += ["active","owner-launch/prepare.reply.json"] if pos else ["owner-refused"]
    maps = dict(pre_override=1,post_override=int(not pos),empty_reads=2,
                before_sha256=fake("before"),after_sha256=fake("after") if pos else fake("before"),
                artifacts={k:fake(k) for k in table},
                rule_counts=dict(file_rules=206 if pos else 0,net_rules=int(pos),exec_rules=26 if pos else 0))
    control = dict(case=case,profile=profile,opa_decision_id=ident,decision_hash=fake("decision"),
                   policy_hash=fake("policy-hash"),verdict_sha256=fake("verdict"),allowed=pos,valid=case<6,
                   reason=s.REASONS[case],vm=comp("vm"),gpu=comp("gpu"),exec_observed=pos,
                   stage="five authenticated admissions" if pos else "agent comparison and OCI stop",
                   first_exec_ns=2 if pos else None,leader_exit_ns=5,observer_dropped=0,
                   observer_records=3 if pos else 1,first_utc=100,last_utc=100.25,
                   markers={"armed":pos,"oci-released":pos,"start-once":pos,
                            "owner-deny":not pos,"owner-stopped":not pos},
                   keys_delivered=int(pos),artifacts={k:fake(k) for k in names})
    return dict(case=case,attempt=f"P1-F-{case:02d}-"+fake("attempt")[:16],
                uid_sha256=fake("uid"),challenge_sha256=fake("challenge"),evidence_sha256=fake("record"),
                opa=opa,control=control,workload=load,table_check=maps,presented=presented,
                physical_link=s.LINK,private_only="synthetic sentinel must never appear in the export")


class SyntheticOnly(unittest.TestCase):
    def setUp(self):
        self.rows = [fixture(i) for i in s.CASES]

    def test_round_trip(self):
        report=s.verify(reversed(self.rows))
        self.assertTrue(report["complete"])
        self.assertEqual(report["counts"],dict(opa_grants=6, starts=2, explicit_refusals=4,valid_pairs=4,
                         key_releases=2,inference_outputs=20,cleaned=6,opa_responses_reconstructed=6))
        self.assertEqual(s.verify(s.load(s._wire(report)),refs=REFS),report)
        self.assertEqual(s.verify(report["attempts"]),report)
        for word in (b"synthetic sentinel",b"owner-launch/",b"private_only",b"transaction",b"pod-record"):
            self.assertNotIn(word,s._wire(report))

    def test_partial(self):
        self.assertRaises(ValueError,s.verify,self.rows[:-1])
        self.assertRaises(ValueError,s.verify,[])
        report=s.verify([self.rows[4]],complete=False)
        self.assertEqual(report["missing_cases"],[2,3,4,5,7])
        self.assertFalse(report["complete"])
        self.assertEqual(report["counts"]["opa_responses_reconstructed"],0)
        self.assertEqual(s.verify([self.rows[4]],complete=False,refs=REFS)["counts"]["opa_responses_reconstructed"],1)
        self.assertRaises(ValueError,s.verify,report)

    def test_uniqueness(self):
        self.assertRaises(ValueError,s.verify,self.rows[:-1]+[self.rows[0]])
        self.assertRaises(ValueError,s.verify,self.rows+[self.rows[0]])
        self.assertRaises(ValueError,s.verify,[self.rows[0],s.project(self.rows[1])],complete=False)
        for k in ("uid_sha256","challenge_sha256","evidence_sha256"):
            rows=copy.deepcopy(self.rows)
            rows[1][k]=rows[0][k]
            with self.subTest(field=k):
                self.assertRaises(ValueError,s.verify,rows)
        rows=copy.deepcopy(self.rows)
        rows[1]["control"]["vm"]["evidenceSHA256"]=rows[0]["control"]["vm"]["evidenceSHA256"]
        self.assertRaises(ValueError,s.verify,rows)

    def test_reject_incomplete_or_contradictory_evidence(self):
        changes=[
            (2,"control.keys_delivered",False),(3,"control.markers.armed",False),
            (3,"control.observer_dropped",1),(4,"control.exec_observed",True),
            (4,"control.reason","GPUReferenceMismatch"),(4,"control.valid",False),
            (5,"control.first_exec_ns",1),(6,"control.valid",True),(7,"control.reason","AcquisitionError"),
            (3,"control.vm.state","expired"),(5,"control.vm.referenceSHA256",h("unapproved")),
            (7,"control.gpu.state","invalid"),(6,"control.gpu.evidenceSHA256",h("invented")),
            (6,"presented",["gpu","vm"]),(7,"presented",["vm"]),
            (4,"workload.denial_sha256",h("other")),(3,"workload.cuda_nvml_assignment",False),
            (3,"workload.inference_outputs",9),(5,"workload.key_releases",1),
            (2,"opa.allow",False),(2,"opa.rego_sha256",h("wrong")),
            (4,"opa.response_sha256",h("wrong")),(5,"opa.rego_revision",h("wrong")),
            (6,"table_check.post_override",0),(4,"table_check.rule_counts.exec_rules",1),
            (2,"table_check.empty_reads",1),(3,"table_check.artifacts.observation",h("other")),
            (2,"physical_link","unverified"),(4,"attempt","unknown"),(2,"case",True),
        ]
        for n,key,value in changes:
            rows=copy.deepcopy(self.rows)
            current=rows[n-2]
            parts=key.split(".")
            for segment in parts[:-1]:
                current=current[segment]
            current[parts[-1]]=value
            with self.subTest(case=n,key=key):
                self.assertRaises(ValueError,s.verify,rows)

    def test_missing_handoff_or_signed_denial(self):
        for i,k in ((2,"owner-launch/confirm.receipt.json"),(3,"observer/result.json"),(4,"signed-denial.json")):
            item=fixture(i)
            del item["control"]["artifacts"][k]
            self.assertRaises(ValueError,s.project,item)

    def test_summary_and_encoding(self):
        x=s.verify(self.rows)
        x["counts"]["starts"]=4
        self.assertRaises(ValueError,s.verify,x)
        x=s.verify(self.rows)
        x["attempts"][1]["extra"]="synthetic"
        self.assertRaises(ValueError,s.verify,x)
        self.assertRaises(ValueError,s.verify,self.rows,refs=dict(REFS,gpu_ueid_sha256=h("foreign")))
        self.assertRaises(ValueError,s.load,b'{"case":2,"case":2}')
        self.assertRaises(ValueError,s.load,b'{"last":NaN}')


if __name__=="__main__":
    unittest.main()
