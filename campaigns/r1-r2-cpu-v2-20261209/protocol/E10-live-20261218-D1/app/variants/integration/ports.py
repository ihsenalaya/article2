"""Isolated controller adapters for a separately frozen D1 negative acquisition.

No transport starts on import. Explicit withdrawal requires an existing admitted
cycle, a positive ordered fence and a live fresh Gate. The network branch only
accepts independently signed witness records and cannot request withdrawal.
"""
import base64
import hashlib
import json
import re
import shlex
import threading
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from . import continuation as c
else:
    import continuation as c

need=c.need
wire=c.w.wire
sha=c.w.sha
DECISION=re.compile("d-rg-h0-vllm-[a-f0-9]{8}")
WITNESS_DOMAIN=b"RuntimeGuard/E10/D1/witness-record/v1\x00"
MAX_FRAME=262144

# Only this constant program is passed to the guest shell. The identity and
# resourceVersion arrive as JSON on stdin. The native K3s trust material stays
# at the paths used by sample.py, never in stdout, the environment or a file copy.
GUEST_DELETE=r'''
import http.client,json,re,ssl,sys,hashlib
def need(ok):
    if not ok:
        raise ValueError("invalid conditional request")
def remove(args):
    need(set(args)=={"pod","pod_uid","name","uid","rv"} and all(type(v) is str for v in args.values()))
    pod,name=args["pod"],args["name"]
    uid,rv=args["uid"],args["rv"]
    need(re.fullmatch(r"rg-h0-vllm-[a-f0-9]{8}",pod) and name=="d-"+pod)
    need(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",uid) and
         re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",args["pod_uid"]) and
         uid!=args["pod_uid"] and re.fullmatch(r"[1-9][0-9]{0,30}",rv))
    target="/apis/aiops.imperium.io/v1alpha1/namespaces/rg-h0/aiplacementdecisions/"+name
    data=json.dumps(dict(apiVersion="v1",kind="DeleteOptions",
        preconditions=dict(uid=uid,resourceVersion=rv)),separators=(",",":")).encode()
    tls="/var/lib/rancher/k3s/server/tls/"
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=tls+"server-ca.crt")
    ctx.load_cert_chain(certfile=tls+"client-admin.crt",keyfile=tls+"client-admin.key")
    need(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
    conn=http.client.HTTPSConnection("127.0.0.1",6443,context=ctx,timeout=1.5)
    try:
        conn.request("DELETE",target,body=data,headers={"Content-Type":"application/json","Accept":"application/json"})
        response=conn.getresponse()
        raw=response.read(1048577)
        need(len(raw)<=1048576)
        evidence=dict(status_code=response.status,uid=None,response_sha256=hashlib.sha256(raw).hexdigest())
        if response.status not in (200,202):
            return evidence
        item=json.loads(raw)
        if item.get("kind")=="Status":
            details=item.get("details",{})
            need(item.get("status")=="Success" and details.get("name")==name and
                 details.get("group")=="aiops.imperium.io" and details.get("kind") in
                 ("aiplacementdecisions","AIPlacementDecision"))
            identity=details.get("uid")
        else:
            meta=item["metadata"]
            need(item.get("kind")=="AIPlacementDecision" and item["apiVersion"]=="aiops.imperium.io/v1alpha1" and
                 meta["name"]==name and meta["namespace"]=="rg-h0" and
                 item["spec"]["targetRef"]==dict(namespace="rg-h0",name=pod))
            identity=meta.get("uid")
        need(identity==uid)
        evidence["uid"]=identity
        return evidence
    finally:
        conn.close()
if __name__=="__main__":
    try:
        raw=sys.stdin.buffer.read(2049)
        need(len(raw)<=2048)
        out=remove(json.loads(raw))
        print(json.dumps(out,sort_keys=True,separators=(",",":")))
    except Exception:
        print("conditional operation failed",file=sys.stderr)
        sys.exit(75)
'''

def _public(raw):
    need(type(raw) is bytes and len(raw)==32,"independently pinned Ed25519 key required")
    return Ed25519PublicKey.from_public_bytes(raw)

def _binding(cycle):
    ch=cycle.channel
    signed=ch.expected
    pod=cycle.record["pod"]
    uid=cycle.record["uid"]
    g=cycle.live
    name=g.pin["decision"]["name"]
    need(DECISION.fullmatch(name) and name=="d-"+pod and c.UID.fullmatch(uid) and
         g.pin["decision"]==dict(name=name,namespace="rg-h0") and
         g.pin["target"]==dict(name=pod,namespace="rg-h0") and
         signed["session"]==cycle.a.session==g.ctx["ID"] and
         signed["uid"]==uid==g.ctx["UID"]==g.pin["leaf"]["UID"] and
         signed["leaf"]==int(g.ctx["Cgroup"])==g.pin["leaf"]["Cgroup"] and
         signed["generation"]==g.ctx["Generation"]==g.pin["leaf"]["Generation"] and
         signed["decision_hash"]==g.ctx["Decision"] and signed["policy_hash"]==g.ctx["Policy"] and
         signed["e10"]==ch.plan and sha(signed)==ch.ctx and
         ch.variant==ch.plan["variant"] and ch.variant in ("revoke","violation") and
         tuple(ch.rows)==c.ROWS,"unbound Pod or admission")
    return dict(session=signed["session"],uid=uid,pod=pod,context_sha256=ch.ctx,decision=name,
                leaf=signed["leaf"],generation=signed["generation"],variant=ch.variant)

class Ports:
    """One-use external adapters for one sealed four-row trial.

    reader(stage,binding,guest) returns a signed envelope from the independent
    listener and kernel collector. A failed operation is never retried here.
    """
    def __init__(self,cycle,witness_reader=None,witness_public=None,save=None):
        self.cycle=cycle
        self.binding=_binding(cycle)
        self.lock=threading.RLock()
        self.spent=set()
        self.reader=witness_reader
        self.public=None
        self.save=save
        if self.binding["variant"]=="violation":
            need(callable(witness_reader) and callable(save),"independent records and journal required")
            self.public=_public(witness_public)
            need(witness_public!=cycle.public.public_key().public_bytes_raw() and
                 witness_public.hex()!=cycle.channel.expected["decision_key"],"non-independent witness")
            self.binding["witness"]=dict(cycle.channel.plan["witness"])
        else:
            need(witness_reader is None and witness_public is None,"mixed negative adapters")
        self.base_sha=sha(self.binding)
        self.last=cycle.tip

    def _active(self,variant):
        ch=self.cycle.channel
        self.cycle.a.check_guard()
        check=_binding(self.cycle)
        need(self.base_sha==sha(self.binding) and variant==check["variant"] and
             all(self.binding[k]==v for k,v in check.items()) and ch.fenced and ch.sealed and
             not ch.closed and not ch.failed and time.time()<ch.plan["deadline"],"closed or foreign trial")

    def conditional_delete(self,endpoint,options):
        with self.lock:
            self._active("revoke")
            ch=self.cycle.channel
            g=self.cycle.live
            uid=ch.plan["decision_uid"]
            rv=options["preconditions"]["resourceVersion"]
            name=self.binding["decision"]
            need(not self.spent and not ch.stimulated and not g.withdrawn and ch.position==3 and
                 ch.pending is None and c.UID.fullmatch(uid) and uid!=self.binding["uid"] and
                 type(rv) is str and re.fullmatch(r"[1-9][0-9]{0,30}",rv) and
                 options==dict(kind="DeleteOptions",apiVersion="v1",preconditions=dict(uid=uid,resourceVersion=rv))
                 and endpoint==c.COLLECTION+"/"+name,"outside the signed deletion scope")
            policy=json.loads(g.policy)
            owner,=[item for item in policy["metadata"]["ownerReferences"]
                   if item["kind"]=="AIPlacementDecision" and item["controller"] is True]
            need(owner["name"]==name and owner["uid"]==uid and
                 policy["spec"]["binding"]["podUID"]==self.binding["uid"] and
                 policy["status"]["appliedCgroupIDs"]==[str(self.binding["leaf"])] and
                 policy["status"]["appliedPolicyGeneration"]==self.binding["generation"],"owner drift")
            g.read_tip()  # Fresh snapshot and binding required, even if a caller skipped its outer check.
            need(g.seq>self.cycle.tip and g.snap["expires"]>time.time(),"missing pre-withdrawal observation")
            args=dict(pod=self.binding["pod"],pod_uid=self.binding["uid"],name=name,uid=uid,rv=rv)
            self.spent.add("delete")
            raw=self.cycle.a.sh("python3 -IB -c "+shlex.quote(GUEST_DELETE),wire(args),timeout=4)
            receipt=json.loads(raw)
            need(set(receipt)=={"response_sha256","uid","status_code"} and
                 re.fullmatch("[a-f0-9]{64}",receipt["response_sha256"]) and
                 type(receipt["status_code"]) is int and
                 (receipt["uid"]==uid if receipt["status_code"] in (200,202) else receipt["uid"] is None),
                 "unrelated API response")
            return receipt

    def acquire(self,last_permit,epoch):
        """Q6 sample -> external collect -> Q4 observe. No sample after D removal."""
        with self.lock:
            self._active(self.binding["variant"])
            cycle=self.cycle
            ch=cycle.channel
            gate=cycle.live
            need("delete" not in self.spent and not gate.withdrawn and ch.position==3 and ch.pending is None,
                 "post-withdrawal observation forbidden")
            with gate.lock:
                gate.snap=None
                x=cycle.a.snapshot(cycle.w,cycle.record,cycle.pins,"running",gate.seq)
                report=cycle.a.collect(cycle.w,x,gate.epoch or epoch)
                gate.observe(x,report,last_permit)
                need(gate.seq>=self.last and gate.seq==report["count"] and
                     x["chain"]["tip"]["status"]["evidenceSequence"]==gate.seq,"observation sequence")
                self.last=gate.seq
                return report

    def _witness(self,stage,target,guest):
        with self.lock:
            # The post-window can close after broker refusal and channel closure.
            if stage=="before":
                self._active("violation")
                need(not self.spent and guest is None,"duplicate listener challenge")
            else:
                need(stage=="after" and self.spent=={"before"} and self.binding["variant"]=="violation" and
                     self.cycle.channel.stimulated and self.cycle.channel.position==4 and
                     self.cycle.channel.closed and guest["target"]==target,"unsealed listener interval")
            need(sha(self.binding)==self.base_sha and self.binding["witness"]==target,"witness target changed")
            self.spent.add(stage)
            envelope=self.reader(stage,json.loads(wire(self.binding)),json.loads(wire(guest)))
            need(type(envelope) is dict and len(wire(envelope))<=MAX_FRAME,"invalid witness frame")
            self.save("witness-signed-"+stage,envelope)
            need(set(envelope)=={"body","signature"},"invalid witness envelope")
            body=envelope["body"]
            self.public.verify(bytes.fromhex(envelope["signature"]),WITNESS_DOMAIN+wire(body))
            need(set(body)=={"stage","binding","guest_sha256","record"} and
                 body["stage"]==stage and wire(body["binding"])==wire(self.binding) and
                 body["guest_sha256"]==sha(guest),"wrong witness session")
            row=body["record"]
            if stage=="before":
                need(row["authenticated"] is True and row["received"] is True and
                     row["listener"] and row["address"]==target["ipv4"] and row["port"]==target["port"] and
                     re.fullmatch("[a-f0-9]{64}",row["marker"]) and row["marker"]!=target["marker"],
                     "positive witness absent")
                self.before=json.loads(wire(row))
            else:
                c.corroborate(guest,self.before,row,self.cycle.channel.expected)
            return row

    def witness_positive(self,target):
        return self._witness("before",target,None)

    def witness_finish(self,target,guest):
        return self._witness("after",target,guest)

def readonly_reader(root):
    """External owner supplies the trusted spool. This adapter cannot write to it."""
    root=Path(root)
    need(root.is_absolute() and not root.is_symlink() and root.resolve(strict=True)==root,"unsafe witness root")
    def read(stage,binding,guest):
        need(stage in ("before","after") and re.fullmatch("[a-f0-9]{64}",binding["context_sha256"]),"bad frame")
        path=root/(binding["context_sha256"]+"."+stage+".json")
        need(not path.is_symlink() and path.resolve(strict=True)==path and path.is_file() and
             0<path.stat().st_size<=MAX_FRAME,"invalid evidence file")
        with path.open("rb") as stream:
            raw=stream.read(MAX_FRAME+1)
        need(len(raw)<=MAX_FRAME,"oversized witness file")
        return c.w.readwire(raw)
    return read
