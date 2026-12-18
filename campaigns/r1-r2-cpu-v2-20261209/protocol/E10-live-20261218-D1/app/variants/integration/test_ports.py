"""Conditional D and signed witness adapter tests. No network, real keys or VM files."""
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch,Mock
from types import SimpleNamespace as Obj
import json
import hashlib
import ssl
import http.client
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import ports as p

HERE=Path(__file__).resolve().parent
UID="22222222-2222-2222-2222-222222222222"
OWNER="11111111-1111-1111-1111-111111111111"
POD="rg-h0-vllm-12345678"
NAME="d-"+POD
TARGET=dict(ipv4="10.24.20.100",port=32181,marker="a"*64)
OPTIONS=dict(apiVersion="v1",kind="DeleteOptions",preconditions=dict(uid=OWNER,resourceVersion="9"))
URL=p.c.COLLECTION+"/"+NAME

class Ports(unittest.TestCase):
    def setUp(self):
        self.sender=Ed25519PrivateKey.generate()
        self.witness=Ed25519PrivateKey.generate()
        self.saved={}
        self.args=dict(pod=POD,pod_uid=UID,name=NAME,uid=OWNER,rv="9")
        self.result=dict(status_code=200,uid=OWNER,response_sha256="b"*64)
        self.endpoint=dict(apiVersion=p.c.API,kind="AIPlacementDecision",metadata=dict(name=NAME,
            namespace="rg-h0",uid=OWNER,annotations={"credential":"synthetic"}),spec=dict(
            targetRef={"name":POD,"namespace":"rg-h0"}))
        self.recipient_party="receipt"

    def cycle(self,variant):
        plan=dict(variant=variant,deadline=int(time.time())+60)
        if variant=="violation":
            plan["witness"]=TARGET
        else:
            plan["decision_uid"]=OWNER
        ctx=dict(session="s",uid=UID,leaf=42,generation=2,decision_hash="D",policy_hash="P",e10=plan,
                 pid=9191,container_id="id",boot="boot",decision_key="0"*64)
        ch=Obj(expected=ctx,variant=variant,plan=plan,ctx=p.sha(ctx),rows=list(p.c.ROWS),sealed=True,
            fenced=True,failed=False,position=3,pending=None,closed=False,stimulated=False)
        gate=Obj(ctx=dict(UID=UID,ID="s",Cgroup="42",Generation=2,Decision="D",Policy="P"),
            pin=dict(target={"name":POD,"namespace":"rg-h0"},decision={"name":NAME,"namespace":"rg-h0"},
                     leaf=dict(Cgroup=42,UID=UID,Generation=2)),withdrawn=False,read_tip=Mock(),
            seq=4,snap={"expires":time.time()+6},epoch="epoch",lock=threading.RLock())
        policy=dict(metadata=dict(ownerReferences=[dict(kind="AIPlacementDecision",name=NAME,uid=OWNER,controller=True)]),
                    spec=dict(binding=dict(podUID=UID)),status=dict(appliedCgroupIDs=["42"],appliedPolicyGeneration=2))
        gate.policy=p.wire(policy)
        a=Obj(session="s",check_guard=Mock(),sh=Mock(return_value=p.wire(self.result)))
        return Obj(channel=ch,record=dict(pod=POD,uid=UID),live=gate,a=a,tip=3,
                     public=self.sender,w="fixture",pins={})

    def guest(self,response,*,status=200,args=None,check_hostname=True):
        ns={"__name__":"test_only"}
        exec(compile(p.GUEST_DELETE,"<constant guest request>","exec"),ns)
        ctx=Mock(check_hostname=check_hostname,verify_mode=ssl.CERT_REQUIRED)
        conn=Mock()
        conn.getresponse.return_value=Obj(status=status,read=lambda limit:p.wire(response))
        with patch.object(ssl,"SSLContext",return_value=ctx) as tls, \
             patch.object(http.client,"HTTPSConnection",return_value=conn) as client:
            result=ns["remove"](self.args if args is None else args)
        tls.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        client.assert_called_once_with("127.0.0.1",6443,context=ctx,timeout=1.5)
        ctx.load_verify_locations.assert_called_once_with(cafile="/var/lib/rancher/k3s/server/tls/server-ca.crt")
        ctx.load_cert_chain.assert_called_once_with(
            certfile="/var/lib/rancher/k3s/server/tls/client-admin.crt",
            keyfile="/var/lib/rancher/k3s/server/tls/client-admin.key")
        self.assertEqual(conn.request.call_args.args,("DELETE",URL))
        self.assertEqual(json.loads(conn.request.call_args.kwargs["body"]),OPTIONS)
        conn.close.assert_called_once()
        return result

    def test_guest_tls_exact_endpoint_and_redaction(self):
        value=self.guest(self.endpoint)
        self.assertEqual(value["uid"],OWNER)
        self.assertEqual(set(value),{"status_code","uid","response_sha256"})
        self.assertNotIn("synthetic",str(value))
        self.assertEqual(self.guest(dict(kind="Status",status="Success",details=dict(uid=OWNER,name=NAME,
             group="aiops.imperium.io",kind="aiplacementdecisions")),status=202)["uid"],OWNER)

    def test_guest_untrusted_or_changed_identity(self):
        with self.assertRaises(ValueError):
            self.guest(self.endpoint,check_hostname=False)
        for args in (dict(self.args,uid=UID),dict(self.args,rv=""),dict(self.args,method="PATCH"),
                     dict(self.args,pod="other"),dict(self.args,name="d-*")):
            with self.assertRaises(ValueError):
                self.guest(self.endpoint,args=args)
        with self.assertRaises(ValueError):
            self.guest(dict(self.endpoint,metadata=dict(name=NAME,namespace="rg-h0",uid=UID)))

    def test_no_retry_or_follow_on_conflict_redirect_or_failure(self):
        for status in (301,401,404,409,500):
            value=self.guest({"status":"Failure"},status=status)
            self.assertEqual((value["uid"],value["status_code"]),(None,status))
        c=self.cycle("revoke")
        ports=p.Ports(c)
        c.a.sh.side_effect=TimeoutError()
        with self.assertRaises(TimeoutError):
            ports.conditional_delete(URL,OPTIONS)
        with self.assertRaises(ValueError):
            ports.conditional_delete(URL,OPTIONS)
        self.assertEqual(c.a.sh.call_count,1)

    def test_one_call_and_no_arbitrary_path(self):
        c=self.cycle("revoke")
        ports=p.Ports(c)
        for endpoint,opts in ((URL+"?x=1",OPTIONS),(URL,dict(OPTIONS,preconditions=dict(uid=UID,resourceVersion="9"))),
                             (URL,dict(OPTIONS,extra=True))):
            with self.assertRaises(ValueError):
                ports.conditional_delete(endpoint,opts)
        c.a.sh.assert_not_called()
        self.assertEqual(ports.conditional_delete(URL,OPTIONS),self.result)
        self.assertEqual(json.loads(c.a.sh.call_args.args[1]),self.args)
        with self.assertRaises(ValueError):
            ports.conditional_delete(URL,OPTIONS)
        c.a.sh.assert_called_once()

    def test_snapshot_identity_or_deadline_fails_before_deletion(self):
        for mutate in ("expiry","fence","token","owner"):
            c=self.cycle("revoke")
            ports=p.Ports(c)
            if mutate=="expiry":
                c.live.snap["expires"]=0
            elif mutate=="fence":
                c.channel.fenced=False
            elif mutate=="token":
                c.channel.expected["decision_hash"]="changed"
            else:
                q=json.loads(c.live.policy)
                q["metadata"]["ownerReferences"][0]["uid"]=UID
                c.live.policy=p.wire(q)
            with self.assertRaises(ValueError):
                ports.conditional_delete(URL,OPTIONS)
            c.a.sh.assert_not_called()

    def test_q6_snapshot_collect_observe_contract(self):
        c=self.cycle("revoke")
        ports=p.Ports(c)
        samples=[]
        tip=dict(status=dict(evidenceSequence=5))
        x=dict(chain=dict(tip=tip))
        report=dict(count=5)
        c.a.snapshot=Mock(return_value=x)
        c.a.collect=Mock(return_value=report)
        c.live.observe=Mock(side_effect=lambda *args:setattr(c.live,"seq",5))
        last={"Body":"fixture"}
        self.assertEqual(ports.acquire(last,"epoch"),report)
        c.a.snapshot.assert_called_once_with("fixture",c.record,c.pins,"running",4)
        c.a.collect.assert_called_once_with("fixture",x,"epoch")
        c.live.observe.assert_called_once_with(x,report,last)
        c.live.withdrawn=True
        with self.assertRaises(ValueError):
            ports.acquire(last,"epoch")

    def signed(self,stage,binding,guest):
        def positive(marker):
            return dict(address=TARGET["ipv4"],port=TARGET["port"],marker=marker,received=True,
                        authenticated=True,listener="remote")
        if stage=="before":
            record=positive("b"*64)
        else:
            record=dict(after=positive("d"*64),listener="remote",lost=0,complete=True,marker=TARGET["marker"],
                        received=False,local_error_ns=100,intersite_error_ns=500000,
                        kernel=[dict(uid=UID,container="id",boot="boot",generation=2,leaf=42,host_pid=9191,
                              host_tid=9191,pid=1,tid=1,ip=TARGET["ipv4"],port=TARGET["port"],entry_ns=3,
                              verdict_ns=4,return_ns=5,decision=1,mode=1,retval=-1)])
        body=dict(stage=stage,binding=binding,guest_sha256=p.sha(guest),record=record)
        return dict(body=body,signature=self.witness.sign(p.WITNESS_DOMAIN+p.wire(body)).hex())

    def adapter(self,reader):
        c=self.cycle("violation")
        signed=p.Ports(c,reader,self.witness.public_key().public_bytes_raw(),
                       lambda name,frame:self.saved.update({name:frame}))
        return c,signed

    def test_signed_listener_bound_to_guest(self):
        c,ports=self.adapter(self.signed)
        self.assertTrue(ports.witness_positive(TARGET)["received"])
        c.channel.closed=c.channel.stimulated=True
        c.channel.position=4
        row=dict(pid=1,tid=1,begin_ns=2,connect_end_ns=6,target=TARGET,connect_errno=1,
                 connect_timeout=False,sent=False)
        self.assertFalse(ports.witness_finish(TARGET,row)["received"])
        self.assertEqual(set(self.saved),{"witness-signed-before","witness-signed-after"})
        with self.assertRaises(ValueError):
            ports.witness_finish(TARGET,row)
        with self.assertRaises(ValueError):
            ports.conditional_delete(URL,OPTIONS)
        c.a.sh.assert_not_called()

    def test_disallow_unbound_or_tampered_witness(self):
        c=self.cycle("violation")
        with self.assertRaises(ValueError):
            p.Ports(c,self.signed,self.sender.public_key().public_bytes_raw(),Mock())
        def tamper(*args):
            frame=self.signed(*args)
            frame["body"]["record"]["received"]=False
            return frame
        _,ports=self.adapter(tamper)
        with self.assertRaises(InvalidSignature):
            ports.witness_positive(TARGET)
        self.assertTrue(self.saved)
        _,ports=self.adapter(lambda stage,binding,guest:self.signed(stage,dict(binding,leaf=101),guest))
        with self.assertRaises(ValueError):
            ports.witness_positive(TARGET)

    def test_readonly_spool(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            root=Path(tmp).resolve()
            c,ports=self.adapter(p.readonly_reader(root))
            data=p.wire(self.signed("before",ports.binding,None))
            f=root/(ports.binding["context_sha256"]+".before.json")
            f.write_bytes(data)
            self.assertEqual(ports.witness_positive(TARGET)["listener"],"remote")
            self.assertEqual(f.read_bytes(),data)
            self.assertEqual(list(root.iterdir()),[f])

if __name__=="__main__":
    unittest.main(verbosity=2)
