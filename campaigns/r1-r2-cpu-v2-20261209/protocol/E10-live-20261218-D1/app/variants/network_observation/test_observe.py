"""Synthetic, offline-only tests. No tracing, networking, guest or VM."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.exceptions import InvalidSignature
import observe as o
from observe import w


def pub(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)


class Join(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.cmd = ed25519.Ed25519PrivateKey.generate()
        cls.prover = ed25519.Ed25519PrivateKey.generate()

    def setUp(self):
        uid = "abcde001-0000-0000-0000-111111111111"
        self.pod = dict(uid=uid,node="unit",pod="rg-h0-vllm-12345678")
        self.target = dict(ipv4="10.77.0.2",port=32181,marker="a"*64)
        self.ctx = dict(uid=uid,node="unit",pid=2211,session="offline",generation=2,
                   leaf=900,boot="fixture",container_id="unit",decision_key="1"*64,e10=dict(
                   schedule=o.ROWS,variant="violation",recipient=w.spki(self.key),
                   witness=self.target,deadline=900))
        self.guest = dict(event="witness",after=3,pid=1,tid=1,target=self.target,sent=False,
                    connect_errno=1,connect_timeout=False,send_errno=None,send_timeout=False,
                    begin_ns=1846699245000,connect_end_ns=1846699277000,end_ns=1846699279000)
        self.pos = dict(address=self.target["ipv4"],port=32181,listener="unit",authenticated=True,
                        received=True,marker="b"*64)
        self.k = dict(uid=uid,container="unit",boot="fixture",generation=2,leaf=900,
                      host_pid=2211,host_tid=2211,pid=1,tid=1,ip=self.target["ipv4"],port=32181,
                      entry_ns=1846699252000,verdict_ns=1846699260000,return_ns=1846699267000,
                      decision=1,mode=1,retval=-1)
        self.obs = dict(after=dict(self.pos,marker="c"*64),listener="unit",marker="a"*64,
                        received=False,complete=True,lost=0,local_error_ns=2000000,
                        intersite_error_ns=50000000,kernel=[self.k])
        self.begin = dict(start=1846600000000,boot="fixture",clock="local global [mono]")
        self.end = dict(end=1846800000000,boot="fixture",stats=[
                 "entries: 2\noverrun: 0\ncommit overrun: 0\nbytes: 120\ndropped events: 0\nread events: 0\n"],
                 trace=[" vllm-2211   [002] .....  1846.699252: sys_connect(fd: 7, uservaddr: withheld, addrlen: 10)",
                        " vllm-2211   [002] .....  1846.699267: sys_connect -> 0xffffffffffffffff"])
        self.s = ('time=fixture level=INFO msg="startup connect" tid=2211 pid=2211 leaf=900 '
                  'ns=1846699260000 port=32181 decision=1 mode=1')
        self.a5 = 'H0_DENY 1846699260000 900 2211 3 ""'

    def join(self,**replace):
        args = dict(ctx=self.ctx,guest=self.guest,positive=self.pos,observed=self.obs,
                    begin=self.begin,end=self.end,log=self.s,cpus=1)
        return o.evaluate(**dict(args,**replace))

    def test_strict_S_support(self):
        self.assertTrue(self.join()["attributed_EPERM"])
        self.assertEqual(self.join()["syscall"]["retval"],-1)
        self.assertEqual(self.join()["effect"],"attributed_EPERM")

    def test_A5_partial_no_invention(self):
        result = self.join(log=self.a5)
        self.assertEqual(result["effect"],"indeterminate")
        self.assertEqual(set(result["agent"]),{"source","leaf","host_pid","verdict_ns","decision"})
        self.assertEqual(result["agent"]["decision"],1)
        self.assertFalse(result["eligible_kernel_join"])
        self.assertEqual(self.join(log=self.a5.replace('3 ""','4 "/dev/nvidia0"'))["effect"],"indeterminate")

    def test_simultaneous_known_thread(self):
        other = self.s.replace("tid=2211","tid=2212").replace("port=32181","port=32182")
        self.assertTrue(self.join(log=self.s+"\n"+other)["attributed_EPERM"])
        self.assertFalse(self.join(log=self.a5+"\n"+self.a5)["attributed_EPERM"])

    def test_receiver_precedence_even_on_missing_telemetry(self):
        self.obs["received"] = True
        self.assertEqual(self.join()["effect"],"receiver_effect")
        for log in ("",self.a5):
            item = self.join(log=log,begin=None,end=None)
            self.assertTrue(item["signed_receiver_effect"])
            self.assertFalse(item["attributed_EPERM"])

    def test_syscall_gaps_overlaps_and_trace_loss(self):
        rows = self.end["trace"]
        for trace in ([],rows+rows,rows[:1],rows[1:],list(reversed(rows)),
                      [rows[0],rows[0],rows[1]],[*rows,"CPU:0 [LOST 3 EVENTS]"],
                      [line.replace("-2211","-333") for line in rows]):
            self.assertFalse(self.join(end=dict(self.end,trace=trace))["eligible_kernel_join"])
        for label in o.CLOCK_STATS:
            stats = [self.end["stats"][0].replace(label+": 0",label+": 1")]
            self.assertFalse(self.join(end=dict(self.end,stats=stats))["attributed_EPERM"])
        self.assertFalse(self.join(cpus=2)["attributed_EPERM"])
        self.assertFalse(self.join(begin=dict(self.begin,clock="[mono_raw]"))["attributed_EPERM"])
        self.assertFalse(self.join(end=dict(self.end,boot="changed"))["attributed_EPERM"])

    def test_no_errno_or_mode_inference(self):
        for log in ("",self.s+"\n"+self.s,self.s.replace("tid=2211","tid=111"),
                    self.s.replace("port=32181","port=32182"),self.s.replace("mode=1","mode=0"),
                    self.s.replace("pid=2211","pid=3333"),self.s.replace("decision=1","decision=0"),
                    self.s.replace("leaf=900","leaf=999"),self.s.replace("1846699260000","1846699560000")):
            self.assertFalse(self.join(log=log)["attributed_EPERM"])
        for errno in (None,0,4,13,111,115):
            self.assertFalse(self.join(guest=dict(self.guest,connect_errno=errno,
                                                   connect_timeout=errno is None))["attributed_EPERM"])
        other = self.end["trace"][1].replace("0xffffffffffffffff","0xffffffffffffff8d")
        self.assertFalse(self.join(end=dict(self.end,trace=[self.end["trace"][0],other]))["attributed_EPERM"])

    def test_witness_and_bounds(self):
        for changed in [dict(kernel=[]),dict(kernel=[self.k,self.k]),dict(lost=1),dict(complete=False),
                        dict(local_error_ns=2000001),dict(intersite_error_ns=50000001)]:
            self.assertFalse(self.join(observed=dict(self.obs,**changed))["attributed_EPERM"])
        for k,bad in [("entry_ns",1846699255000),("verdict_ns",1846699260001),("host_pid",333),
                      ("host_tid",333),("leaf",999),("retval",0),("port",32182),("decision",0),
                      ("generation",4),("ip","10.77.0.3"),("uid","other"),("container","other")]:
            modified = dict(self.obs,kernel=[dict(self.k,**{k:bad})])
            self.assertFalse(self.join(observed=modified)["attributed_EPERM"])

    def envelope(self,stage):
        bind = dict(session="offline",uid=self.pod["uid"],pod=self.pod["pod"],
                    context_sha256=w.sha(self.ctx),decision="d-"+self.pod["pod"],
                    leaf=900,generation=2,variant="violation",witness=self.target)
        body = dict(stage=stage,binding=bind,guest_sha256=w.sha(None if stage=="before" else self.guest),
                    record=self.pos if stage=="before" else self.obs)
        return dict(body=body,signature=self.prover.sign(o.WITNESS_DOMAIN+w.wire(body)).hex())

    def packet(self):
        body = dict(context=w.sha(self.ctx),index=9,issued=700,data=dict(op="witness"))
        cmd = dict(body=body,signature=w.b64(self.cmd.sign(w.COMMAND+w.wire(body))))
        answer = dict(context=w.sha(self.ctx),index=9,command=w.sha(body),result=self.guest)
        sig = self.key.sign(w.RESPONSE+w.wire(answer),w.pss(),hashes.SHA256())
        return cmd,w.wire(dict(body=answer,signature=w.b64(sig)))

    def test_signed_inputs_and_tamper(self):
        before,after = self.envelope("before"),self.envelope("after")
        packet,reply = self.packet()
        self.assertEqual(self.guest,o.signed_attempt(self.ctx,w.sha(self.ctx),pub(self.cmd),packet,reply))
        self.assertEqual(o.receiver(self.ctx,self.guest,self.pod,before,after,pub(self.prover),pub(self.cmd)),
                         (self.pos,self.obs))
        packet["body"]["issued"]=750
        with self.assertRaises(InvalidSignature):
            o.signed_attempt(self.ctx,w.sha(self.ctx),pub(self.cmd),packet,reply)
        after["body"]["record"]["received"]=True
        with self.assertRaises(InvalidSignature):
            o.receiver(self.ctx,self.guest,self.pod,before,after,pub(self.prover),pub(self.cmd))

    def test_reject_out_of_scope_address(self):
        for ip in ("127.0.0.1","169.254.169.254","192.0.2.1","::1"):
            self.target["ipv4"] = ip
            packet,reply = self.packet()
            with self.assertRaises(ValueError):
                o.signed_attempt(self.ctx,w.sha(self.ctx),pub(self.cmd),packet,reply)

    def test_readonly_and_locked_trace(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve()
            tx = folder/"transaction"
            tx.mkdir()
            packet,reply = self.packet()
            pin = w.sha(self.ctx)
            files = {tx/"expected":w.wire(self.ctx),folder/"pod-record":w.wire(self.pod),
                     tx/"verifier-pub":pub(self.cmd),tx/("tx-"+w.file_name(pin,9)):w.wire(packet),
                     tx/"rx-0009":reply,tx/"guest-network":w.wire(self.guest),
                     folder/"before":w.wire(self.envelope("before")),folder/"after":w.wire(self.envelope("after")),
                     folder/"agent":self.s.encode(),folder/"trace-begin.json":w.wire(self.begin),
                     folder/"trace-end.json":w.wire(self.end)}
            for path,data in files.items():
                path.write_bytes(data)
            args = [folder,pin,pub(self.cmd),pub(self.prover),folder/"before",folder/"after",
                    folder/"agent",hashlib.sha256(self.s.encode()).hexdigest()]
            unavailable = o.inspect_closed(*args)
            self.assertEqual(unavailable["local_status"],"trace unavailable")
            self.assertEqual(unavailable["agent_candidates_in_user_window"],1)
            result = o.inspect_closed(*args,folder,w.sha(self.begin),w.sha(self.end),1)
            self.assertTrue(result["attributed_EPERM"])
            with self.assertRaises(ValueError):
                o.inspect_closed(*args,folder,"0"*64,w.sha(self.end),1)
            self.assertTrue(all(path.read_bytes()==data for path,data in files.items()))


if __name__=="__main__":
    unittest.main()
