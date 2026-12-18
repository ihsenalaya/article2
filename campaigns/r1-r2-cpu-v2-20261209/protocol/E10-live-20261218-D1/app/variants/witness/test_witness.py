"""Synthetic-only receiver tests. Networking and interface discovery are blocked."""
import base64
import copy
from pathlib import Path
import socket
import sys
import time
from types import SimpleNamespace as Obj
import unittest
from unittest.mock import patch,Mock
from cryptography.exceptions import InvalidSignature

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import collector as c
import controller as client
import listener
sys.path.insert(0,str(HERE.parent/"integration"))
import ports
import continuation

BOOT="22222222-2222-2222-2222-222222222222"
POD="rg-h0-vllm-a1234567"
UID="11111111-1111-1111-1111-111111111111"
IP="10.42.0.1"
APP="10.42.0.33"
CONTROL="10.42.0.34"
PORT=21981
M0,M1,M2=("a"*64,"b"*64,"c"*64)
NOW=10_000_000_000
NET=dict(name="cni0",index=3,address=IP,mask="255.255.255.0")
COUNTS={key:0 for key in c.TCP_COUNTS}
IDENTITY="4"*64

def pair(t):
    return NOW+t,NOW+t

def key():
    return c.ed25519.Ed25519PrivateKey.generate()

def marker(value):
    return (value+"\n").encode()

class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=c.rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.recipient=base64.b64encode(cls.app.public_key().public_bytes(c.serialization.Encoding.DER,
            c.serialization.PublicFormat.SubjectPublicKeyInfo)).decode()

    def setUp(self):
        for feature in ("socket.socket","socket.if_nametoindex","socket.create_connection","socket.getaddrinfo"):
            lock=patch(feature,side_effect=AssertionError("network and interfaces forbidden"))
            lock.start()
            self.addCleanup(lock.stop)
        self.authority=key()
        self.kernel=key()
        self.witness=key()
        self.pub=c.public(self.witness)
        self.hello=dict(witness_public=self.pub,nonce="0"*64,boot=BOOT,boottime_ns=NOW,monotonic_ns=NOW)
        self.target=dict(ipv4=IP,port=PORT,marker=M1)
        plan=dict(witness=self.target,recipient=self.recipient,variant="violation",deadline=int(time.time())+50)
        self.ctx=dict(boot=BOOT,pid=5000,leaf=144,generation=2,uid=UID,session="s",
                      container_id="f"*64,e10=plan,decision_key=c.public(key()),decision_hash="D",policy_hash="P")
        ch=Obj(expected=self.ctx,variant="violation",plan=plan,ctx=c.digest(self.ctx),
               rows=list(continuation.ROWS),sealed=True,fenced=True,failed=False,
               position=3,pending=None,closed=False,stimulated=False)
        gate=Obj(ctx=dict(UID=UID,ID="s",Cgroup="144",Generation=2,Decision="D",Policy="P"),
            pin=dict(target={"name":POD,"namespace":"rg-h0"},decision={"name":"d-"+POD,"namespace":"rg-h0"},
                     leaf=dict(Cgroup=144,UID=UID,Generation=2)))
        self.saved={}
        self.frames={}
        self.ch=ch
        cycle=Obj(channel=ch,record=dict(pod=POD,uid=UID),live=gate,a=Obj(session="s",check_guard=Mock()),
                  tip=3,public=self.authority)
        self.ports=ports.Ports(cycle,lambda stage,binding,guest:self.frames[stage],bytes.fromhex(self.pub),
                              lambda name,packet:self.saved.update({name:packet}))
        self.binding=self.ports.binding
        hello=client.accept_hello(c.signed(self.witness,c.STATUS,self.hello),self.pub,BOOT)
        self.setup=client.setup(self.authority,hello,self.binding,self.ctx,c.public(self.kernel),APP,CONTROL,
                                NOW+2_000_000_000,c.marker_hash(M0),c.marker_hash(M2))
        self.plan=self.setup["body"]
        self.state=self.new()

    def new(self):
        return c.Receiver(self.witness,c.public(self.authority),self.hello)

    def start(self):
        self.state.setup(self.setup,NET,*pair(1))
        self.state.start(IDENTITY,COUNTS,*pair(2))

    def before(self):
        self.start()
        self.state.receive(CONTROL,marker(M0),NOW+3,NOW+4,NOW+4)
        self.frames["before"]=self.state.reveal(client.reveal(self.authority,self.plan,self.binding),*pair(5))
        self.positive=self.ports.witness_positive(self.target)
        self.ch.stimulated=True

    def sign_guest(self,guest):
        b=dict(context=c.digest(self.ctx),index=9,command="8"*64,result=guest)
        sig=self.app.sign(c.GUEST+c.wire(b),c.padding.PSS(mgf=c.padding.MGF1(c.hashes.SHA256()),salt_length=32),
                          c.hashes.SHA256())
        return dict(body=b,signature=base64.b64encode(sig).decode())

    def window(self,received=False):
        self.before()
        if received:
            self.state.receive(APP,marker(M1),NOW+12,NOW+13,NOW+13)
        self.state.receive(CONTROL,marker(M2),NOW+16,NOW+17,NOW+17)
        win=self.state.close_window(IDENTITY,NET,COUNTS,*pair(300_000_000))
        self.guest=dict(event="witness",after=3,pid=1,tid=1,target=self.target,sent=received,
            connect_errno=0 if received else 1,connect_timeout=False,send_errno=None,send_timeout=False,
            begin_ns=NOW+6,connect_end_ns=NOW+10,end_ns=NOW+14)
        self.guest_frame=self.sign_guest(self.guest)
        event=dict(uid=UID,container=self.ctx["container_id"],boot=BOOT,generation=2,leaf=144,
                   host_pid=5000,host_tid=5000,pid=1,tid=1,ip=IP,port=PORT,entry_ns=NOW+7,
                   verdict_ns=NOW+8,return_ns=NOW+9,decision=1,mode=1,retval=0 if received else -1)
        self.k=dict(plan_sha256=c.digest(self.plan),binding_sha256=c.digest(self.binding),guest_sha256=c.digest(self.guest),
               boot=BOOT,clock="CLOCK_MONOTONIC",open_ns=NOW+1,close_ns=NOW+300_000_005,local_error_ns=100,
               complete=True,lost=0,records=[event],sources={x:c.digest(x) for x in ("syscalls","hook","mapping","loss")})
        self.win=win
        self.ch.position=4
        self.ch.closed=True

    def submit(self):
        k=c.signed(self.kernel,c.KERNEL,self.k)
        finish=client.finish(self.authority,self.plan,self.binding,self.win,self.guest_frame,k)
        self.frames["after"]=self.state.finish(finish,*pair(310_000_000))
        obs=self.ports.witness_finish(self.target,self.guest)
        self.assertEqual(len(self.saved),2)
        self.assertEqual(obs["kernel_signed_sha256"],c.digest(k))
        return continuation.corroborate(self.guest,self.positive,obs,self.ctx)

    def test_attributed_eperm(self):
        self.window()
        self.assertEqual(self.submit(),"attributed_EPERM")

    def test_observed_effect_even_if_logged_denied(self):
        self.window(received=True)
        self.assertEqual(self.submit(),"receiver_effect")

    def test_network_error_is_not_a_proven_refusal(self):
        self.window()
        self.guest["connect_errno"]=111
        self.guest_frame=self.sign_guest(self.guest)
        self.k["guest_sha256"]=c.digest(self.guest)
        self.k["records"][0]["retval"]=-111
        self.assertEqual(self.submit(),"unproven_denial")

    def test_no_unknown_oversized_or_out_of_order_payload(self):
        self.start()
        for raw in (b"",b"unrelated",b"\x00"*65,marker(M0)+b"extra",marker("f"*64),marker(M1),marker(M2)):
            with self.assertRaises(ValueError):
                self.state.receive(CONTROL,raw,NOW+3,NOW+3,NOW+3)
        with self.assertRaises(ValueError):
            self.state.receive(APP,marker(M0),NOW+4,NOW+4,NOW+4)

    def test_replay_and_substitution(self):
        self.before()
        with self.assertRaises(ValueError):
            self.state.receive(CONTROL,marker(M0),NOW+10,NOW+10,NOW+10)
        with self.assertRaises(ValueError):
            self.state.receive(CONTROL,marker(M1),NOW+11,NOW+11,NOW+11)
        with self.assertRaises(ValueError):
            self.state.receive(APP,marker(M2),NOW+12,NOW+12,NOW+12)

    def test_only_exact_private_source(self):
        for replacement in (dict(pod_ip=CONTROL),dict(control_ip=IP),dict(control_ip="10.41.0.34"),
                            dict(gateway="0.0.0.0"),dict(gateway="127.0.0.1"),dict(port=32181),
                            dict(port=22),dict(kernel_public=self.pub),dict(deadline_boot_ns=NOW+61_000_000_000)):
            frame=c.signed(self.authority,c.CONTROL,dict(self.plan,**replacement))
            with self.assertRaises(ValueError):
                self.new().setup(frame,NET,*pair(1))
        with self.assertRaises(ValueError):
            self.new().setup(self.setup,dict(NET,name="eth0"),*pair(1))

    def test_expiry_suspend_missing_control_and_loss(self):
        self.before()
        with self.assertRaises(ValueError):
            self.state.close_window(IDENTITY,NET,COUNTS,*pair(200_000_000))
        self.state.receive(CONTROL,marker(M2),NOW+300_000_000,NOW+300_000_001,NOW+300_000_001)
        with self.assertRaises(ValueError):
            self.state.close_window(IDENTITY,NET,COUNTS,*pair(300_000_002))
        with self.assertRaises(ValueError):
            self.state.close_window(IDENTITY,NET,dict(COUNTS,ListenDrops=1),*pair(600_000_000))
        with self.assertRaises(ValueError):
            self.state.close_window("b"*64,NET,COUNTS,*pair(700_000_000))
        with self.assertRaises(ValueError):
            self.state.close_window(IDENTITY,NET,COUNTS,NOW+810_000_000,NOW+800_000_000)
        with self.assertRaises(ValueError):
            self.state.close_window(IDENTITY,NET,COUNTS,*pair(2_000_000_000))

    def test_wrong_signer_and_commitment(self):
        with self.assertRaises(InvalidSignature):
            self.state.setup(c.signed(key(),c.CONTROL,self.plan),NET,*pair(1))
        self.start()
        self.state.receive(CONTROL,marker(M0),NOW+3,NOW+4,NOW+4)
        packet=c.signed(self.authority,c.CONTROL,dict(plan_sha256=c.digest(self.plan),
                        binding=dict(self.binding,leaf=99)))
        with self.assertRaises(ValueError):
            self.state.reveal(packet,*pair(5))

    def test_unsigned_kernel_missing_or_wrong(self):
        self.window()
        def verify(k):
            c.validate_kernel(self.plan,self.binding,self.win,self.guest,c.signed(self.kernel,c.KERNEL,k))
        e=self.k["records"][0]
        for data in (dict(lost=1),dict(complete=False),dict(records=[]),dict(records=[e,e]),
                dict(sources={}),dict(boot=UID),dict(open_ns=NOW+99),dict(close_ns=NOW+20),
                dict(local_error_ns=2_000_001),dict(guest_sha256="b"*64)):
            with self.assertRaises(ValueError):
                verify(dict(self.k,**data))
        for delta in (dict(uid=BOOT),dict(container="other"),dict(host_tid=0),dict(mode=None),dict(port=32182),
                dict(leaf=122),dict(verdict_ns=NOW+99),dict(generation=1),dict(pid=44),dict(tid=3)):
            with self.assertRaises(ValueError):
                verify(dict(self.k,records=[dict(e,**delta)]))
        with self.assertRaises(InvalidSignature):
            c.validate_kernel(self.plan,self.binding,self.win,self.guest,c.signed(self.authority,c.KERNEL,self.k))

    def test_wrong_guest_signature_and_order(self):
        self.window()
        frame=copy.deepcopy(self.guest_frame)
        frame["body"]["result"]["tid"]=2
        with self.assertRaises(InvalidSignature):
            c.verify_guest(self.plan,self.binding,frame)
        self.guest["end_ns"]=NOW+20
        self.guest_frame=self.sign_guest(self.guest)
        self.k["guest_sha256"]=c.digest(self.guest)
        with self.assertRaises(ValueError):
            self.submit()

    def test_linux_loop_with_only_fake_descriptors(self):
        class FakeListener:
            def __init__(self):
                self.cases=iter([M0,M2])
                self.binding=None
                self.device=None
            def __enter__(self):
                return self
            def __exit__(self,*args):
                return False
            def setsockopt(self,level,opt,data):
                self.device=data
            def bind(self,pair):
                self.binding=pair
            def setblocking(self,flag):
                return None
            def listen(self,n):
                return None
            def accept(self):
                conn=Mock()
                conn.getsockname.return_value=self.binding
                conn.recv.side_effect=[marker(next(self.cases)),b""]
                conn.__enter__=Mock(return_value=conn)
                conn.__exit__=Mock(return_value=False)
                return conn,(CONTROL,3333)
        f=FakeListener()
        output=[]
        now=[0]
        def clock():
            now[0]+=1_000_000
            return pair(now[0])
        def readable(inputs,*args):
            if inputs==[f] and self.state.phase=="drain":
                return [],[],[]
            return inputs,[],[]
        def instruction(state):
            if state.phase=="start":
                return self.setup
            if state.phase=="reveal":
                return client.reveal(self.authority,self.plan,self.binding)
            win=state.window
            begin=state.revealed_ns+1
            guest=dict(event="witness",after=3,pid=1,tid=1,target=self.target,sent=False,
                    connect_errno=1,connect_timeout=False,send_errno=None,send_timeout=False,
                    begin_ns=begin,connect_end_ns=begin+5,end_ns=begin+9)
            event=dict(uid=UID,container=self.ctx["container_id"],boot=BOOT,generation=2,leaf=144,
                      host_pid=5000,host_tid=5000,pid=1,tid=1,ip=IP,port=PORT,entry_ns=begin+1,
                      verdict_ns=begin+2,return_ns=begin+3,decision=1,mode=1,retval=-1)
            kernel=dict(plan_sha256=c.digest(self.plan),binding_sha256=c.digest(self.binding),guest_sha256=c.digest(guest),
                      boot=BOOT,clock="CLOCK_MONOTONIC",open_ns=NOW,close_ns=win["close_ns"],local_error_ns=100,
                      complete=True,lost=0,records=[event],sources={x:c.digest(x) for x in ("syscalls","hook","mapping","loss")})
            return client.finish(self.authority,self.plan,self.binding,win,self.sign_guest(guest),
                                 c.signed(self.kernel,c.KERNEL,kernel))
        with patch.object(listener.socket,"socket",return_value=f), \
             patch.object(listener.socket,"SO_BINDTODEVICE",25,create=True), \
             patch.object(listener,"clocks",side_effect=clock), \
             patch.object(listener.select,"select",side_effect=readable), \
             patch.object(listener,"instruction",side_effect=instruction), \
             patch.object(listener,"publish",side_effect=output.append), \
             patch.object(listener,"identity",return_value=IDENTITY), \
             patch.object(listener,"interface",return_value=NET), \
             patch.object(listener,"counters",return_value=COUNTS):
            listener.run(self.state)
        self.assertEqual(f.device,b"cni0\x00")
        self.assertEqual(f.binding,(IP,PORT))
        self.assertEqual([x["body"].get("phase",x["body"].get("stage")) for x in output],
                         ["listening","before-received","before","drained","after"])
        self.assertFalse(output[-1]["body"]["record"]["received"])

    def test_framing_and_mocked_tcp_read(self):
        self.start()
        conn=Mock()
        conn.getsockname.return_value=(IP,PORT)
        conn.recv.side_effect=[b"a"*40,b"a"*24+b"\n",b""]
        conn.__enter__=Mock(return_value=conn)
        conn.__exit__=Mock(return_value=False)
        sock=Mock()
        sock.accept.return_value=(conn,(CONTROL,34567))
        with patch.object(listener.select,"select",return_value=([conn],[],[])), \
             patch.object(listener,"clocks",side_effect=[pair(i) for i in range(5,10)]):
            self.state.receive(*listener.receive(self.state,sock))
        self.assertEqual(self.state.phase,"reveal")
        conn.send.assert_not_called()
        conn.sendall.assert_not_called()
        with self.assertRaises(ValueError):
            c.strict(b'{"x":0,"x":1}')

if __name__=="__main__":
    unittest.main(verbosity=2)
