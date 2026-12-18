"""Single-use external authority for the R5 hook and the three A2 live queries.

The caller supplies the protected verifier's admission state and live reader.
None of those inputs are taken from the requesting container or from a TCP body.
This module does not allocate infrastructure, grant data keys or run a model.
"""
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import sys
import time
from contextlib import closing
from reports import need, sha, strict

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE.parent/"H100-activation-20261218"),str(HERE.parent/"H100-R5-20261217")]
import secure_transport as transport
import continuity
import preflight as gate

wire=transport.wire
stages=transport.STAGES

def pub(key):
    return key.public_key().public_bytes_raw().hex()

def init_ledger(path):
    # Once per new reservation. Never recreate the authority ledger during recovery.
    with path.open("xb") as f:
        os.chmod(path,0o600)
    with closing(sqlite3.connect(path)) as db,db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE used(id TEXT PRIMARY KEY, session TEXT, stage TEXT, digest TEXT)")
    return path.stat().st_ino

class Authority:
    def __init__(self, *, host, client, observed, ledger, inode, release, verifier, inspect):
        self.host=strict(wire(host))
        self.raw=wire(client)
        self.client=strict(self.raw)
        ctx=self.client["context"]
        self.observed=strict(wire(observed))
        self.action=host["action"]
        self.file,self.inode=ledger,inode
        self.release,self.verifier=release,verifier
        self.inspect=inspect
        self.i=0
        self.closed=False
        self.start=time.monotonic()
        self.until=ctx["deadline"]
        need(self.action in ("H0-transformers","H0-vllm") and self.action==client["action"],"unapproved engine")
        need(0<self.until-time.time()<=15 and host["deadline"]==self.until,"deadline")
        for field in ("session","uid","decision_key"):
            need(ctx[field]==host[field],"session drift")
        need(host["release_key"]==pub(release) and client["verifier_key"]==pub(verifier)
             and client["assignment_key"]==host["assignment_key"],"key pins")
        need(len({pub(release),pub(verifier),client["assignment_key"],ctx["decision_key"]})==4,"key separation")
        need(all(observed[k]==ctx[k] for k in ("pid","leaf","container_id","boot")) and
             observed["process_start_ticks"]==host["process_start_ticks"] and
             ctx["process_start_ns"]==observed["process_start_ticks"]*10**9//host["clk_tck"],"process identity")

    def record(self,ids,stage,q):
        f=self.file
        need(f.is_absolute() and f.resolve()==f and f.is_file() and f.stat().st_ino==self.inode and
             f.stat().st_uid==os.getuid() and not f.stat().st_mode&0o077,"unavailable nonce ledger")
        with closing(sqlite3.connect(f.as_uri()+"?mode=rw",uri=True,timeout=1)) as db,db:
            db.execute("PRAGMA synchronous=FULL")
            for key in ids:
                db.execute("INSERT INTO used VALUES(?,?,?,?)",(key,self.host["session"],stage,sha(wire(q))))

    def read(self,stage):
        # The independent collector must re-read all volatile facts each time.
        x=self.inspect(stage)
        b=x["body"]
        ctx=self.client["context"]
        now=time.time()
        need(wire(b["context"])==wire(ctx) and b["action"]==self.action and x["observed"]==self.observed,"workload drift")
        need(b["deadline"]==self.until and b["issued"]<=now<self.until and now-b["issued"]<5,"expired snapshot")
        report=x["report"]
        need(report["valid"] is True and report["authorized_and_compliant"] is True
             and report["count"]>=1 and report["count"]==x["api_sequence"]
             and report["digest"]==x["api_payload_digest"] and re.fullmatch("[0-9a-f]{64}",report["digest"]),"T continuity")
        need(all(report[k]==ctx[k] for k in ("uid","leaf","binding_hash","generation","decision_hash","policy_hash"))
             and report["agent"]==ctx["admission"]["agent"] and report["epoch"]==self.host["epoch"],"T outside context")
        need(all(x[k] is True for k in ("immutable_model","observed_oci_peer","native_hooks",
            "fresh_assignment","shutdown_protected","mount_identity","gpu_controls_passed","no_pending_cleanup")),"missing independent evidence")
        need(re.fullmatch("[0-9a-f]{64}",x["maps_sha256"]),"map identity")
        proc=dict(self.observed,session=ctx["session"],container_name="vllm")
        binding=continuity.correlate(x["permit"],self.client["assignment_key"],proc,ctx["admission"],
                                    ctx["decision_key"],x["proof"],b,now)
        need(binding["tpm_binding"]==ctx["binding_hash"] and binding["evidence"]==ctx["attestation_hash"]
             and binding["uid"]==ctx["uid"] and binding["image"]==self.host["image"]
             and binding["model"]==self.host["model"],"attestation pins")
        binding["maps"]=x["maps_sha256"]
        b=dict(b,immutable_model=x["immutable_model"],native_hooks=x["native_hooks"],observed_oci_peer=x["observed_oci_peer"])
        receipt=dict(body=b,signature=self.verifier.sign(gate.canonical(b)).hex())
        gate.validate(receipt,pub(self.verifier),ctx,now,self.action)
        if self.i:
            need(wire(self.binding)==wire(binding) and report["count"]>=self.last["count"],"changed assignment or rollback")
            if report["count"]==self.last["count"]:
                need(report["digest"]==self.last["digest"],"T changed at same sequence")
        self.last=report.copy()
        self.binding=binding
        return receipt

    def reply(self,incoming):
        need(not self.closed and self.i<len(stages),"closed")
        self.closed=True
        stage=stages[self.i]
        q=incoming if self.i<2 else incoming["request"]
        ctx=self.client["context"]
        need(q["stage"]==stage and q["session"]==ctx["session"] and incoming["observed"]==self.observed,"foreign request")
        need(time.time()<self.until and time.monotonic()-self.start<15,"timeout")
        if self.i<2:
            need(set(q)=={"session","stage","nonce","observed","previous"} and
                 re.fullmatch("[a-f0-9]{64}",q["nonce"]),"hook fields")
            if not self.i:
                need(q["previous"] is None,"previous")
                self.nonce=q["nonce"]
                ids=["hook-"+self.nonce,"launch-"+ctx["nonce"]]
            else:
                need(q["nonce"]==self.nonce and q["previous"]==self.prior,"broken handoff")
                ids=["confirmed-"+self.nonce]
        else:
            need(set(q)=={"stage","session","action","challenge","context_sha256"} and q["action"]==self.action and
                 q["context_sha256"]==sha(self.raw) and re.fullmatch("[0-9a-f]{64}",q["challenge"]),"live context")
            ids=["challenge-"+q["challenge"]]
            if self.i==4:
                ids.append("consumed-"+ctx["nonce"])
        receipt=self.read(stage)
        now=int(time.time())
        need(now<self.until,"late appraisal")
        body=dict(request=q,issued=now,expires=min(self.until,now+(15 if self.i<2 else 5)))
        if self.i<2:
            b=receipt["body"]
            body.update(action=self.action,decision_key=ctx["decision_key"],assignment_key=self.client["assignment_key"],
                 binding=self.binding,nonce_consumed=self.i==1,provisional_deny=b["provisional_deny"],
                 signed_d=b["valid"],verified_p=b["trusted_derive"],effective_enforce=b["map_enforcement"]==1,
                 map_readback=b["map_readback"],agent_live=b["agent_live"],tpm_certified=b["key_certified"],
                 assignment_verified=b["independent_assignment"],protected_shutdown=b["shutdown_protection"],
                 immutable_model=receipt["body"]["immutable_model"],cc_on=b["cc_on"],attestation_fresh=b["fresh_attestation"],
                 no_loss=b["no_trace_loss"],native_hooks=receipt["body"]["native_hooks"])
            key,domain=self.release,transport.OCI
        else:
            key,domain=self.verifier,transport.LIVE
            if self.i==2:
                self.receipt=sha(wire(receipt))
                body.update(reserved_by_external_ledger=True,receipt=receipt)
            else:
                b=receipt["body"]
                body.update(receipt_sha256=self.receipt,observed_oci_peer=b["observed_oci_peer"],external_nonce_consumed=self.i==4,
                            facts=dict(context=ctx,agent_live=b["agent_live"],policy_effective=b["map_readback"],
                            hardware_verified=b["hardware_binding"],shutdown_protected=b["shutdown_protection"],
                            read_only_model_verified=b["immutable_model"]))
        self.record(ids,stage,q)
        need(time.time()<body["expires"] and time.monotonic()-self.start<15,"late commit")
        result=dict(body=body,signature=key.sign(domain+wire(body)).hex())
        self.prior=sha(wire(result))
        self.i+=1
        self.closed=self.i==len(stages)
        return result

def serve(run,authority):
    path=run/"authority.sock"
    need(run.resolve()==run and run.stat().st_uid==os.getuid() and not run.stat().st_mode&0o077,"unsafe path")
    with socket.socket(socket.AF_UNIX) as daemon:
        daemon.bind(str(path))
        try:
            path.chmod(0o600)
            daemon.listen(1)
            for _ in stages:
                end=time.monotonic()+max(0,authority.until-time.time())
                daemon.settimeout(transport.left(end))
                s,_=daemon.accept()
                with s:
                    peer=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    need(peer[1]==os.getuid(),"local peer mismatch")
                    ans=authority.reply(transport.receive(s,end))
                    s.settimeout(transport.left(end))
                    s.sendall(wire(ans)+b"\n")
        finally:
            path.unlink()
