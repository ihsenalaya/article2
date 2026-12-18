"""D1 lab witness state machine. No sockets, file access or API calls in this module."""
import base64
import hashlib
import ipaddress
import json
import re
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,padding,rsa

CONTROL=b"RuntimeGuard/E10/D1/witness-control/v1\0"
STATUS=b"RuntimeGuard/E10/D1/witness-status/v1\0"
OUTPUT=b"RuntimeGuard/E10/D1/witness-record/v1\0"
KERNEL=b"RuntimeGuard/E10/D1/kernel-observation/v1\0"
GUEST=b"RuntimeGuard/E10/D1/response\0"
ABS_MAX_NS=60_000_000_000
GRACE_NS=200_000_000
MAX_MESSAGE=32768
UID=r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
HASH=r"[a-f0-9]{64}"
TCP_COUNTS={"ListenOverflows","ListenDrops","TCPBacklogDrop","TCPRcvQDrop"}
NETWORKS=tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))

def need(cond,reason):
    if not cond:
        raise ValueError(reason)

def exact(x,keys):
    need(type(x) is dict and set(x)==set(keys.split()),"unexpected fields")

def positive(x):
    return type(x) is int and x>0

def match(regex,v):
    return type(v) is str and re.fullmatch(regex,v) is not None

def wire(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def strict(raw):
    need(0<len(raw)<=MAX_MESSAGE,"frame length")
    val=json.loads(raw)
    need(wire(val)==raw,"noncanonical or duplicate fields")
    return val

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(x):
    return sha(wire(x))

def marker_hash(marker):
    need(match(HASH,marker),"marker format")
    return sha(marker.encode("ascii"))

def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()

def signed(key,domain,body):
    return dict(body=body,signature=key.sign(domain+wire(body)).hex())

def verified(pin,domain,packet):
    exact(packet,"body signature")
    need(match(HASH,pin) and match("[0-9a-f]{128}",packet["signature"]),"signature format")
    ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
        bytes.fromhex(packet["signature"]),domain+wire(packet["body"]))
    return packet["body"]

def raw64(value):
    binary=base64.b64decode(value,validate=True)
    need(base64.b64encode(binary).decode()==value,"noncanonical base64")
    return binary

def verify_guest(plan,binding,frame):
    exact(frame,"body signature")
    b=frame["body"]
    exact(b,"context index command result")
    need(b["context"]==binding["context_sha256"] and type(b["index"]) is int and b["index"]==9 and
         match(HASH,b["command"]),"foreign guest reply")
    public_key=serialization.load_der_public_key(raw64(plan["recipient"]))
    need(isinstance(public_key,rsa.RSAPublicKey) and public_key.key_size==3072 and
         public_key.public_numbers().e==65537,"recipient parameters")
    public_key.verify(raw64(frame["signature"]),GUEST+wire(b),
                      padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())
    guest=b["result"]
    exact(guest,"event after pid tid target sent connect_errno connect_timeout send_errno send_timeout begin_ns connect_end_ns end_ns")
    need(guest["event"]=="witness" and guest["after"]==3 and guest["target"]==binding["witness"] and
         all(positive(guest[k]) for k in ("pid","tid","begin_ns","connect_end_ns","end_ns")) and
         guest["begin_ns"]<=guest["connect_end_ns"]<=guest["end_ns"] and
         all(type(guest[k]) is bool for k in ("sent","connect_timeout","send_timeout")) and
         all(guest[k] is None or type(guest[k]) is int and guest[k]>=0 for k in ("connect_errno","send_errno")) and
         (not guest["sent"] or (guest["connect_errno"]==0 and not guest["connect_timeout"] and
         guest["send_errno"] is None and not guest["send_timeout"])),"guest evidence")
    return guest

def validate_kernel(plan,binding,window,guest,envelope):
    b=verified(plan["kernel_public"],KERNEL,envelope)
    exact(b,"plan_sha256 binding_sha256 guest_sha256 boot clock open_ns close_ns local_error_ns complete lost records sources")
    need(b["plan_sha256"]==digest(plan) and b["binding_sha256"]==digest(binding) and
         b["guest_sha256"]==digest(guest) and b["boot"]==plan["boot"] and b["clock"]=="CLOCK_MONOTONIC" and
         b["complete"] is True and type(b["lost"]) is int and b["lost"]==0 and
         positive(b["local_error_ns"]) and b["local_error_ns"]<=2_000_000 and
         positive(b["open_ns"]) and positive(b["close_ns"]) and
         b["open_ns"]<=window["open_ns"]<window["close_ns"]<=b["close_ns"] and
         type(b["records"]) is list and len(b["records"])==1,"unavailable kernel coverage")
    exact(b["sources"],"syscalls hook mapping loss")
    need(all(match(HASH,d) for d in b["sources"].values()),"missing raw commitments")
    e,=b["records"]
    exact(e,"uid container boot generation leaf host_pid host_tid pid tid ip port entry_ns verdict_ns return_ns decision mode retval")
    need(all(positive(e[k]) for k in ("pid","tid","host_pid","host_tid","leaf","generation","entry_ns","verdict_ns","return_ns"))
         and e["pid"]==guest["pid"] and e["tid"]==guest["tid"] and
         e["host_pid"]==e["host_tid"]==plan["host_pid"] and e["uid"]==binding["uid"] and
         e["container"]==plan["container_id"] and e["boot"]==plan["boot"] and
         e["generation"]==binding["generation"] and e["leaf"]==binding["leaf"] and
         e["ip"]==plan["gateway"] and e["port"]==plan["port"] and
         guest["begin_ns"]<=e["entry_ns"]<=e["verdict_ns"]<=e["return_ns"]<=guest["connect_end_ns"] and
         all(type(e[k]) is int for k in ("decision","mode","retval")) and
         e["decision"] in (0,1) and e["mode"] in (0,1) and e["retval"]<=0,"missing or unrelated kernel event")
    return b

def probe_network(plan,interface):
    exact(interface,"name index address mask")
    need(interface["name"]=="cni0" and positive(interface["index"]) and
         interface["address"]==plan["gateway"],"unexpected interface")
    gateway=ipaddress.IPv4Interface(plan["gateway"]+"/"+interface["mask"])
    group=gateway.network
    ips=[ipaddress.IPv4Address(plan[k]) for k in ("gateway","pod_ip","control_ip")]
    need(any(group.subnet_of(net) for net in NETWORKS) and len(set(ips))==3 and
         all(p in group and p not in (group.network_address,group.broadcast_address) for p in ips) and
         positive(plan["port"]) and 1024<=plan["port"]<=65535 and not 30000<=plan["port"]<=32767,
         "target outside private lab or in default NodePort range")

class Receiver:
    def __init__(self,key,authority,hello):
        self.key=key
        self.authority=authority
        self.hello=hello
        self.phase="start"
        self.observed={}
        self.listener=public(key)
        need(self.listener!=authority and hello["witness_public"]==self.listener and
             match(UID,hello["boot"]) and match(HASH,hello["nonce"]),"witness identity")
        self.deadline=hello["boottime_ns"]+ABS_MAX_NS
        self.last=hello["monotonic_ns"]

    def check_time(self,boot_ns,mono_ns):
        need(positive(boot_ns) and positive(mono_ns) and
             self.hello["boottime_ns"]<=boot_ns<self.deadline and self.last<=mono_ns,"expired or regressed clock")
        # Timers always expire against BOOTTIME. Detect suspend or a discontinuity.
        need(abs((boot_ns-self.hello["boottime_ns"])-(mono_ns-self.hello["monotonic_ns"]))<=2_000_000,
             "suspended or inconsistent worker")
        self.last=mono_ns

    def setup(self,packet,interface,boot_ns,mono_ns):
        need(self.phase=="start","duplicate plan")
        plan=verified(self.authority,CONTROL,packet)
        exact(plan,"hello_sha256 binding_sha256 boot deadline_boot_ns gateway port pod_ip control_ip hashes kernel_public recipient host_pid container_id")
        exact(plan["hashes"],"before target after")
        need(plan["hello_sha256"]==digest(self.hello) and plan["boot"]==self.hello["boot"] and
             match(HASH,plan["binding_sha256"]) and positive(plan["deadline_boot_ns"]) and
             plan["deadline_boot_ns"]<=self.deadline and all(match(HASH,x) for x in plan["hashes"].values()) and
             len(set(plan["hashes"].values()))==3 and match(HASH,plan["kernel_public"]) and
             len({plan["kernel_public"],self.authority,self.listener})==3 and positive(plan["host_pid"]) and
             match("(containerd://)?[a-f0-9]{64}",plan["container_id"]),"invalid witness plan")
        probe_network(plan,interface)
        self.deadline=plan["deadline_boot_ns"]
        self.check_time(boot_ns,mono_ns)
        self.plan=strict(wire(plan))
        self.interface=dict(interface)
        self.phase="configured"

    def start(self,identity,counters,boot_ns,mono_ns):
        self.check_time(boot_ns,mono_ns)
        need(self.phase=="configured" and set(counters)==TCP_COUNTS and
             all(type(n) is int and n>=0 for n in counters.values()) and match(HASH,identity),"missing listener controls")
        self.identity=identity
        self.counters=dict(counters)
        self.open_ns=mono_ns
        self.phase="before"

    def receive(self,source,frame,accepted_ns,complete_ns,boot_ns):
        """One short marker per connection. Never interpret a payload or send a response."""
        need(self.phase in ("before","window","target") and
             self.last<=accepted_ns<=complete_ns and complete_ns-accepted_ns<=1_000_000_000,
             "connection outside window")
        self.check_time(boot_ns,complete_ns)
        need(type(frame) is bytes and re.fullmatch(b"[a-f0-9]{64}\\n",frame),"unexpected frame")
        digest_value=sha(frame[:-1])
        labels=[k for k,d in self.plan["hashes"].items() if d==digest_value]
        need(len(labels)==1,"unknown marker")
        label=labels[0]
        need(label not in self.observed and
             source==self.plan["pod_ip" if label=="target" else "control_ip"] and
             ((self.phase=="before" and label=="before") or
              (self.phase=="window" and label in ("target","after")) or
              (self.phase=="target" and label=="after")),"wrong source, order or reuse")
        self.observed[label]=dict(accepted_ns=accepted_ns,received_ns=complete_ns,
                                  source=source,marker_sha256=digest_value)
        if label=="before":
            self.first_marker=frame[:-1].decode("ascii")
            self.phase="reveal"
        elif label=="target":
            self.phase="target"
        else:
            self.last_marker=frame[:-1].decode("ascii")
            self.phase="drain"

    def _positive(self,marker):
        return dict(authenticated=True,received=True,listener=self.identity,address=self.plan["gateway"],
                    port=self.plan["port"],marker=marker)

    def answer(self,stage,guest,record):
        return signed(self.key,OUTPUT,dict(stage=stage,binding=self.binding,
                       guest_sha256=digest(guest),record=record))

    def reveal(self,packet,boot_ns,mono_ns):
        self.check_time(boot_ns,mono_ns)
        need(self.phase=="reveal","no proven positive control")
        r=verified(self.authority,CONTROL,packet)
        exact(r,"plan_sha256 binding")
        binding=r["binding"]
        exact(binding,"session uid pod context_sha256 decision leaf generation variant witness")
        t=binding["witness"]
        exact(t,"ipv4 port marker")
        need(r["plan_sha256"]==digest(self.plan) and digest(binding)==self.plan["binding_sha256"] and
             binding["variant"]=="violation" and match(UID,binding["uid"]) and
             match("rg-h0-vllm-[a-f0-9]{8}",binding["pod"]) and binding["decision"]=="d-"+binding["pod"] and
             match(HASH,binding["context_sha256"]) and positive(binding["leaf"]) and positive(binding["generation"]) and
             match("[a-zA-Z0-9._-]{1,128}",binding["session"]) and
             t["ipv4"]==self.plan["gateway"] and t["port"]==self.plan["port"] and
             marker_hash(t["marker"])==self.plan["hashes"]["target"],"foreign control binding")
        self.binding=strict(wire(binding))
        self.phase="window"
        self.revealed_ns=mono_ns
        return self.answer("before",None,self._positive(self.first_marker))

    def close_window(self,identity,interface,counters,boot_ns,mono_ns):
        self.check_time(boot_ns,mono_ns)
        need(self.phase=="drain" and identity==self.identity and interface==self.interface and
             counters==self.counters and mono_ns-self.observed["after"]["received_ns"]>=GRACE_NS,
             "incomplete, changed or lossy listener")
        self.phase="closed"
        self.window=dict(open_ns=self.open_ns,close_ns=mono_ns,clock="CLOCK_MONOTONIC",
                         boot=self.plan["boot"],counters=counters,observed=self.observed)
        return self.window

    def finish(self,packet,boot_ns,mono_ns):
        self.check_time(boot_ns,mono_ns)
        need(self.phase=="closed","premature result")
        self.phase="spent"
        body=verified(self.authority,CONTROL,packet)
        exact(body,"plan_sha256 guest_frame kernel")
        need(body["plan_sha256"]==digest(self.plan),"wrong receipt plan")
        guest=verify_guest(self.plan,self.binding,body["guest_frame"])
        need(self.revealed_ns<=guest["begin_ns"]<=guest["end_ns"]<=self.observed["after"]["accepted_ns"],
             "missing temporal bracket")
        if "target" in self.observed:
            need(guest["begin_ns"]<=self.observed["target"]["accepted_ns"]<=self.observed["after"]["accepted_ns"],
                 "unrelated target marker")
        k=validate_kernel(self.plan,self.binding,self.window,guest,body["kernel"])
        need(k["close_ns"]<=mono_ns,"postdated trace")
        result=dict(after=self._positive(self.last_marker),listener=self.identity,
                    marker=self.binding["witness"]["marker"],received="target" in self.observed,
                    complete=k["complete"],lost=k["lost"],local_error_ns=k["local_error_ns"],
                    intersite_error_ns=0,timing_scope="same-worker-CLOCK_MONOTONIC",
                    kernel=k["records"],kernel_signed_sha256=digest(body["kernel"]),window=self.window)
        return self.answer("after",guest,result)
