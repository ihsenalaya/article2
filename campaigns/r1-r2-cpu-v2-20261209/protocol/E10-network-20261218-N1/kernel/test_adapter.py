"""Synthetic-only tests. No archived private records, sockets or hardware."""
import sys
import re
from cryptography.hazmat.primitives import serialization
import unittest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

def offline(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system"):
        raise AssertionError("not an offline operation")

if __name__ == "__main__":
    sys.addaudithook(offline)

import adapter as a

s = a.sig
w = a.o.w
stamp = 1846699260000
V1 = f"E10_CONNECT_V1 {stamp} 900 2211 2211 1 1 10.77.0.2 21981"
A5 = f'H0_DENY {stamp} 900 2211 3 ""'
S = ('time=fixture level=INFO msg="startup connect" tid=2211 pid=2211 leaf=900 '
     f'ns={stamp} port=21981 decision=1 mode=1')


# Import the actual offline observer. Never invoke its instrumentation functions.
observer = a.load("contract_kbs_observer", a.HERE.parent/"kbs/observer.py")
commit = observer.commitment


class TestKernel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.cmd, cls.obs, cls.rec = (ed25519.Ed25519PrivateKey.generate() for _ in range(3))

    def setUp(self):
        uid = "abcde001-0000-0000-0000-111111111111"
        self.pod = dict(uid=uid, node="unit", pod="rg-h0-vllm-12345678")
        self.target = dict(ipv4="10.77.0.2", port=21981, marker="a"*64)
        self.ctx = dict(uid=uid, node="unit", pid=2211, session="offline", generation=2,
                        leaf=900, boot="worker", container_id="unit", gpu="fixture",
                        decision_key="1"*64, decision_hash="2"*64, policy_hash="3"*64,
                        binding_hash="4"*64, e10=dict(schedule=a.o.ROWS, variant="violation",
                        recipient=w.spki(self.app), witness=self.target, deadline=900))
        self.guest = dict(event="witness", after=3, pid=1, tid=1, target=self.target, sent=False,
                          connect_errno=1, connect_timeout=False, send_errno=None, send_timeout=False,
                          begin_ns=stamp-15000, connect_end_ns=stamp+17000, end_ns=stamp+19000)
        self.k = dict(uid=uid, container="unit", boot="worker", generation=2, leaf=900,
                      host_pid=2211, host_tid=2211, pid=1, tid=1, ip=self.target["ipv4"], port=21981,
                      entry_ns=stamp-8000, verdict_ns=stamp, return_ns=stamp+7000, decision=1, mode=1, retval=-1)
        self.control = dict(address=self.target["ipv4"], port=21981, listener="fixture", authenticated=True,
                            received=True, marker="b"*64)
        self.seen = dict(after=dict(self.control, marker="c"*64), listener="fixture", marker="a"*64,
                         received=False, complete=True, lost=0, local_error_ns=2000000,
                         intersite_error_ns=50000000, kernel=[self.k])
        self.window = dict(boot="worker", open_ns=stamp-30000, close_ns=stamp+30000,
                           clock="CLOCK_MONOTONIC", intersite_error_ns=50000000, listener_sha256=s.digest("fixture"))
        self.plan = dict(boot="worker", host_pid=2211, container_id="unit", port=21981,
                         gateway=self.target["ipv4"], kernel_public=s.public(self.obs))
        self.start = dict(start=stamp-50000, boot="worker", clock="local global [mono]")
        self.end = dict(end=stamp+50000, boot="worker",
                        stats=["overrun: 0\ncommit overrun: 0\ndropped events: 0\nread events: 0\n"],
                        trace=[" vllm-2211 [000] ..... 1846.699252: sys_connect(fd: 7, uservaddr: withheld, addrlen: 10)",
                               " vllm-2211 [000] ..... 1846.699267: sys_connect -> 0xffffffffffffffff"])
        self.mapping = {k:dict(pid=2211, ns={"2211": 1}, boot="worker", leaf=900,
                               container="unit") for k in ("before", "after")}
        self.loss = dict(cpus=1, boot="worker", lossUnknown=False, eventsDroppedSinceLastEvidence=0)
        self.subject = {key:commit(key, self.ctx[key]) for key in ("session","uid","node","boot","gpu")}
        self.subject.update(a.pick(self.ctx, "generation leaf decision_hash policy_hash binding_hash"),
                            host_pid=2211, container=commit("container","unit"),
                            recipient=a.sha(self.app.public_key().public_bytes(
                            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
                            decision_uid=commit("decision_uid", "fixture"))
        self.profile = dict(source="external-cpu", public_hex=s.public(self.rec), boot_sha256=s.digest("cpu"),
                            placement_sha256=s.digest("external"), address=self.target["ipv4"], port=21981)
        self.log = V1
        self.extra = {}

    def prepare(self):
        h = s.digest(self.ctx)
        body = dict(context=h, index=9, issued=700, data=dict(op="witness"))
        cmd = dict(body=body, signature=w.b64(self.cmd.sign(w.COMMAND+w.wire(body))))
        answer = dict(context=h, index=9, command=s.digest(body), result=self.guest)
        answer_sig = self.app.sign(w.RESPONSE+w.wire(answer), w.pss(), hashes.SHA256())
        binding = dict(session="offline", uid=self.pod["uid"], pod=self.pod["pod"],
                       context_sha256=h, decision="d-"+self.pod["pod"],
                       leaf=900, generation=2, variant="violation", witness=self.target)
        raw = {"trace-begin":s.wire(self.start), "trace-end":s.wire(self.end), "agent":self.log.encode(),
               "mapping":s.wire(self.mapping), "loss":s.wire(self.loss)}
        b = dict(plan_sha256=s.digest(self.plan), binding_sha256=s.digest(binding),
                 guest_sha256=s.digest(self.guest), boot="worker", clock="CLOCK_MONOTONIC",
                 open_ns=stamp-40000, close_ns=stamp+40000, local_error_ns=1000000, complete=True,
                 lost=0, records=[self.k], sources={k:a.sha(raw[l]) for k,l in
                    (("syscalls","trace-end"), ("hook","agent"), ("mapping","mapping"), ("loss","loss"))})
        b.update(self.extra)
        producer = s.signed(self.obs, s.KERNEL, b)
        self.seen["kernel_signed_sha256"] = s.digest(producer)
        raw.update({"expected":s.wire(self.ctx), "pod-record":s.wire(self.pod), "command":s.wire(cmd),
                    "reply":s.wire(dict(body=answer,signature=w.b64(answer_sig))),
                    "guest-network":s.wire(self.guest), "plan":s.wire(self.plan),
                    "kernel":s.wire(producer), "window":s.wire(self.window)})
        for stage, record in (("before",self.control), ("after",self.seen)):
            x = dict(stage=stage,binding=binding,guest_sha256=s.digest(None if stage=="before" else self.guest),
                     record=record)
            raw[stage] = s.wire(s.signed(self.rec, s.OUTPUT, x))
        pins = dict(command_public=s.public(self.cmd), kernel_public=s.public(self.obs),
                    subject=s.digest(self.subject), context_sha256=h, cpus=1,
                    witness=self.profile, raw={k:a.sha(v) for k,v in raw.items()})
        return raw, pins

    def audit(self):
        return a.evidence(*self.prepare(), self.subject, commit)

    def test_kbs_commitment_and_trial_contract(self):
        result = self.audit()
        self.assertTrue(result["eligible"], result)
        self.assertEqual(self.subject["session"], observer.commitment("session", self.ctx["session"]))
        self.assertEqual(self.subject["uid"], observer.commitment("uid", self.ctx["uid"]))
        self.assertEqual(self.subject["recipient"], a.sha(w.un64(self.ctx["e10"]["recipient"])))
        self.assertEqual(result["network"]["marker"], observer.commitment("marker", self.target["marker"]))
        self.assertEqual(result["network"]["subject"], observer.digest(self.subject))
        # Reuse the reviewer's in-memory synthetic builder, never a stored result.
        previous = sys.modules.get("check")
        sys.modules["check"] = a.check
        try:
            fixture = a.load("synthetic_review", a.REVIEW.with_name("test_check.py"))
        finally:
            if previous is None:
                del sys.modules["check"]
            else:
                sys.modules["check"] = previous
        slot = a.check.IDS[0]
        trial = fixture.trial(slot)
        trial.update(network=result["network"], context=self.subject)
        trial["sources"]["kernel_join"] = result["kernel_join"]
        h = observer.digest(self.subject)
        trial["conditions"].update(platform_verified_subject=h, D_verified_subject=h)
        for obj in [*trial["batches"], trial["broker"], trial["pre_T"], trial["post_T"]]:
            obj["subject"] = h
        facts = a.pick(trial["broker"], "subject request_sha256 evaluator_sha256 decision_time_s")
        facts.update(post_T=trial["post_T"], premises=trial["premises"])
        for obj in (trial["broker"], trial["counterfactual"]):
            obj["inputs_sha256"] = observer.digest(facts)
        _, effect, negative = a.check.trial(trial,slot,trial["reservation"],fixture.PINS)
        self.assertEqual((effect, negative), ("attributed_EPERM", True))
        trial["network"]["subject"] = "0"*64
        with self.assertRaises(a.check.Invalid):
            a.check.trial(trial,slot,trial["reservation"],fixture.PINS)

    def test_native_recipient_only(self):
        spki = self.ctx["e10"]["recipient"]
        for wrong in (commit("recipient", spki), a.sha(spki.encode()), a.sha(b"unrelated")):
            self.subject["recipient"] = wrong
            self.assertFalse(self.audit()["eligible"])

    def test_agent_reference_strings(self):
        folder = a.HERE.parent/"agent"
        telemetry = a.load("contract_telemetry", folder/"telemetry.py")
        ip, port = "10.77.42.8", 32181
        self.assertEqual(telemetry.profile(ip,port), 0x082a4d0a)
        text = telemetry.render(ip,port)
        self.assertIn("e.TimestampNs,e.CgroupId,e.Tgid,e.Pid,e.HookMode,e.Decision,", text)
        self.assertIn("byte(d),byte(d>>8),byte(d>>16),byte(d>>24),e.DestPort",text)
        self.assertIn("E10_CONNECT_V1 %d %d %d %d %d %d %d.%d.%d.%d %d", text)
        refs = (folder/"e10_connection_test.go.txt").read_text(encoding="utf-8")
        lines = re.findall(r'"(E10_CONNECT_V1 [^"]+)"', refs)
        self.assertEqual(len(lines), 3)
        for line, (mode, decision) in zip(lines, ((1,1),(1,0),(0,1)), strict=True):
            self.assertEqual(a.parse_v1(line), dict(verdict_ns=9876543210, leaf=19705,
                             host_pid=129, host_tid=231, mode=mode, decision=decision, ip=ip, port=port))

    def test_denial_end_to_end(self):
        for log in (V1, V1+"\n"+A5, S):
            self.log=log
            with self.subTest(log=log):
                result=self.audit()
                self.assertTrue(result["eligible"],result)
                self.assertEqual(result["effect"],"attributed_EPERM")
                self.assertEqual(a.check.network(result["network"],self.subject), "attributed_EPERM")
                self.assertEqual(result["kernel_join"],s.digest(result["private_manifest"]))
                self.assertFalse(result["may_release"] or result["full_trial_verified"])
                text=s.wire(result["network"]).decode()
                for v in (self.target["ipv4"], self.target["marker"], self.pod["uid"]):
                    self.assertNotIn(v,text)

    def test_v1_order_and_strict_shape(self):
        e=a.parse_v1(f"E10_CONNECT_V1 {stamp} 900 223 222 1 0 10.77.0.2 21981")
        self.assertEqual((e["host_pid"],e["host_tid"],e["decision"],e["mode"]),(223,222,0,1))
        for bad in (V1+" x", "time "+V1, V1.replace(" 900 "," 0900 "), V1.replace(" 1 1 "," 2 1 "),
                    V1.replace("10.77.0.2","::1"), V1.replace("10.77.0.2","999.1.1.1"), V1[:-5]+"65536"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                a.parse_v1(bad)

    def test_legacy_or_ambiguous(self):
        for log in (A5, "", V1+"\n"+V1, V1+"\n"+S, V1+"\n"+A5+"\n"+A5, V1.replace("21981","21980"),
                    V1.replace("10.77.0.2","10.77.0.3"), V1.replace(" 1 1 "," 0 1 "),
                    V1.replace("2211 2211","2211 2212"), V1.replace("900","901"),
                    V1+"\n"+V1.replace(str(stamp), str(stamp+1))):
            self.log=log
            with self.subTest(log=log):
                self.assertFalse(self.audit()["eligible"])
        self.log=V1+"\n"+V1.replace("2211 2211","2211 2212")
        self.assertTrue(self.audit()["eligible"])

    def test_received_despite_deny_and_missing_trace(self):
        self.seen["received"]=True
        self.guest.update(connect_errno=0, sent=True)
        self.k["retval"]=0
        self.end["trace"][1]=self.end["trace"][1].replace("0xffffffffffffffff","0")
        result=self.audit()
        self.assertTrue(result["eligible"],result)
        self.assertEqual(result["effect"],"receiver_effect")
        for log in ("", A5):
            self.log=log
            result=self.audit()
            self.assertFalse(result["eligible"])
            self.assertEqual(result["effect"],"receiver_effect")
            self.assertIsNone(result["network"])
        raw,pins=self.prepare()
        del raw["trace-end"]
        result=a.evidence(raw,pins,self.subject,commit)
        self.assertTrue(result["received"])
        self.assertFalse(result["eligible"])

    def test_raw_substitution_and_signature_failures(self):
        raw,pins=self.prepare()
        for key in a.INPUTS:
            with self.subTest(missing=key):
                self.assertFalse(a.evidence({k:v for k,v in raw.items() if k!=key},pins,self.subject,commit)["eligible"])
            with self.subTest(tamper=key):
                self.assertFalse(a.evidence(dict(raw,**{key:raw[key]+b" "}),pins,self.subject,commit)["eligible"])
        for key in ("command","reply","before","after","kernel"):
            damaged=a.o.parse(raw[key])
            damaged["signature"]="0"*128
            raw2=dict(raw,**{key:s.wire(damaged)})
            pins2=dict(pins,raw={k:a.sha(v) for k,v in raw2.items()})
            with self.subTest(signature=key):
                self.assertFalse(a.evidence(raw2,pins2,self.subject,commit)["eligible"])

    def test_loss_identity_and_phase_rejections(self):
        for obj,field,value in (
            (self.loss,"lossUnknown",True), (self.loss,"eventsDroppedSinceLastEvidence",1),
            (self.loss,"cpus",2), (self.window,"clock","CLOCK_BOOTTIME"),
            (self.window,"open_ns",stamp), (self.extra,"lost",1),
            (self.extra,"complete",False), (self.extra,"records",[self.k,self.k]),
            (self.extra,"sources",{}), (self.extra,"clock","realtime"),
            (self.start,"clock","[local] mono"), (self.end,"boot","changed"),
            (self.end,"trace",self.end["trace"]*2),(self.end,"trace",self.end["trace"][:1]),
            (self.end,"stats",["overrun: 1\ncommit overrun: 0\ndropped events: 0\nread events: 0\n"]),
            (self.end,"trace",self.end["trace"]+["LOST 1 EVENTS"]),
            (self.control,"received",False), (self.seen,"lost",1),
            (self.seen["after"],"marker",self.control["marker"]),
            (self.seen,"local_error_ns",2000001), (self.seen,"intersite_error_ns",50000001),
            (self.profile,"source","same-guest"), (self.profile,"boot_sha256",a.sha(b"worker")),
            (self.mapping["before"],"ns",{"2211":1,"2233":1}),
            (self.mapping["after"],"leaf",901), (self.mapping["after"],"pid",2233),
            (self.k,"entry_ns",stamp-13000), (self.k,"generation",3), (self.k,"host_tid",2212),
            (self.k,"uid","other"), (self.k,"decision",0), (self.k,"retval",0),
            (self.guest,"connect_errno",113), (self.guest,"connect_timeout",True),
            (self.subject,"policy_hash", "7"*64), (self.subject,"session","8"*64)):
            with self.subTest(field=field):
                old=obj.get(field)
                obj[field]=value
                try:
                    self.assertFalse(self.audit()["eligible"])
                finally:
                    if old is None:
                        obj.pop(field)
                    else:
                        obj[field]=old


if __name__ == "__main__":
    unittest.main(verbosity=2)
