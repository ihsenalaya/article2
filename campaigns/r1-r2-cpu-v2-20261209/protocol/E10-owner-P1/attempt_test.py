"""Private, offline integration test of the D10 handler and the P1 callbacks.

Replays development credentials at acquisition time. The runtime, cluster
status, TPM and cgroup journal are explicitly simulated. No remote command runs.
"""
import argparse
import ast
import base64
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
import attempt as api
import attempt_replay as replay
from owner_stack import prepare


def require(q, why="test failed"):
    if not q:
        raise AssertionError(why)


def read(path):
    return json.loads(path.read_bytes())


def simulated_maps(cg, override):
    vals = (1,0,0,0,0,0,override,0)
    return dict(cgroup_configs=[dict(key=list(cg.to_bytes(8,"little")),value=list(vals))])


def authorize(gate, w, trial, observed, pin, q, ckey, rkey, key, decision_key):
    # Exercise the original five-stage authority and its SQLite nonce ledger.
    # Only the observations that need a physical H100 are supplied as fixtures.
    import authority
    pub = authority.pub
    b = trial["Body"]
    leaf = b["Leaf"]
    pid, uid, boot, cg, now = b["PID"], leaf["UID"], b["Boot"], leaf["Cgroup"], b["Issued"]
    host = dict(uid=uid, session=b["Session"], action="E10", assignment_key=key,
                release_key=pub(rkey), verifier_key=pub(ckey), model=leaf["ModelDigest"],
                image=leaf["ImageDigest"].split("@sha256:")[1], epoch="mock",
                deadline=b["Expires"], decision_key=decision_key,
                process_start_ticks=observed["process_start_ticks"], clk_tck=100)
    ctx = dict(leaf=cg, boot=boot, pid=pid, uid=uid, session=b["Session"],
               generation=leaf["Generation"], decision_hash=b["Decision"], policy_hash=b["Policy"],
               deadline=host["deadline"], container_id=b["Container"], admission=pin,
               binding_hash=b["Binding"], attestation_hash=b["Evidence"], nonce="b"*64,
               decision_key=decision_key, process_start_ns=host["process_start_ticks"]*10**7)
    client = dict(context=ctx, action="E10", assignment_key=key, verifier_key=pub(ckey))
    report = dict(count=1, digest="c"*64, valid=True, authorized_and_compliant=True,
                  uid=uid,leaf=cg,binding_hash=b["Binding"],decision_hash=b["Decision"],
                  policy_hash=b["Policy"],epoch=host["epoch"],generation=ctx["generation"],agent=pin["agent"])
    proof = dict(Assignment=leaf["AssignmentSHA256"], **{k:b[k] for k in
                 ("Binding","Challenge","Evidence","Session","KeyName")})
    data = dict(context=ctx,action="E10",issued=now,deadline=ctx["deadline"],provisional_deny=True,
                valid=True,trusted_derive=True,map_enforcement=1,map_readback=True,agent_live=True,
                key_certified=True,independent_assignment=True,shutdown_protection=True,cc_on=True,
                fresh_attestation=True,no_trace_loss=True,hardware_binding=True,
                token=(w/"token").read_text(),policy=q,paths=q["spec"]["deviceAccess"]["allowedDevicePaths"])
    snapshot = dict(report=report,body=data,observed=observed,api_sequence=1,api_payload_digest=report["digest"],
                    permit=(w/"permit").read_bytes(),proof=proof,immutable_model=True,observed_oci_peer=True,
                    native_hooks=True,fresh_assignment=True,shutdown_protected=True,mount_identity=True,
                    gpu_controls_passed=True,no_pending_cleanup=True,maps_sha256=api.sha(api.wire(simulated_maps(cg,0))))
    ledger = w/"uses.db"
    auth = authority.Authority(host=host,client=client,observed=observed,ledger=ledger,
           inode=authority.init_ledger(ledger),release=rkey,verifier=ckey,inspect=lambda stage:copy.deepcopy(snapshot))
    api.capture(auth, w)
    previous = None
    for i, stage in enumerate(api.STAGES):
        common = dict(session=ctx["session"],stage=stage)
        if i < 2:
            request = dict(common,nonce="1"*64,observed=observed,previous=previous)
        else:
            request = dict(observed=observed,request=dict(common,action="E10",challenge=str(i)*64,
                           context_sha256=api.sha(api.wire(client))))
        previous = api.sha(api.wire(auth.reply(request)))
    require(auth.i == 5 and auth.closed)


def validate_fixture(gate, receipt, public_hex, ctx, now, action):
    """No H0 comparison or real GPU controls in this simulation."""
    body = replay._signed(receipt, public_hex, b"")
    gate.verified_policy(body,ctx["admission"],ctx["decision_key"],now)
    gate.check_receipt(gate.audit,body,ctx,now)


def simulate(gate, case, src, tree, w, issue=None):
    v = read(src/"agent-input.json")
    status = read(src/"agent-result.json")["attestation"]
    statement, p = v["Permit"], v["Policy"]
    b = statement["Body"]
    leaf = b["Leaf"]
    pid, uid, boot, cg, now = b["PID"], leaf["UID"], b["Boot"], leaf["Cgroup"], b["Issued"]
    rec = dict(pod=p["spec"]["targetRef"]["name"], uid=uid, node=leaf["Node"])
    ob = dict(pid=pid, leaf=cg, boot=boot, process_start_ticks=200, container_id=b["Container"])
    evidence = dict(id=b["Container"], boot=boot, pid=pid, status="created", utc=now-3)
    hook = dict(state=dict(pid=pid), observed=ob, after_nvidia=evidence)
    o = dict(PID=pid, Cgroup=str(cg), StartTicks=200, UID=uid, Boot=boot, ContainerID=b["Container"],
             OCIConfigSHA256="mount")
    pin = dict(leaf=leaf, target=p["spec"]["targetRef"], decision=p["spec"]["placementDecisionRef"],
               agent=v["ExpectedAgent"])
    trust = dict(Challenge=b["Challenge"], Recipient=b["OwnerVerdict"]["Recipient"], KeyName=b["KeyName"])
    ready = dict(pid=pid, leaf=cg, start_ticks=200, boot=boot, start_ns=20, exe="/test/runc", simulated=False)
    negative = case > 3
    ckey = ed25519.Ed25519PrivateKey.generate()
    rkey = ed25519.Ed25519PrivateKey.generate()
    cycle = SimpleNamespace(record=rec, root=w/"transaction", public=ckey, secret=True,
                            live=None, channel=None, task=None, broker=None)
    cycle.root.mkdir()
    for name in ("spec", "enrolled", "verifier-pub"):
        api.keep(cycle.root/name, {})
    if issue == "broker":
        cycle.broker = object()
    host = w/"guest"
    root = host/uid
    root.mkdir(parents=True)
    api.keep(root/"entered", hook)
    for name, value in (("observation",o),("pod-record",rec),("pin",pin),("policy",p),("hook",hook),
                        ("tpm",trust),("verifier",dict(Session=dict(ID=b["Session"],UID=uid,Recipient=trust["Recipient"])))):
        api.keep(w/name, value)
    api.keep(w/"permit", gate.audit.wire(statement))
    api.keep(w/"decision.pub", v["DecisionKey"].encode())
    api.keep(w/"token", v["Decision"]["metadata"]["annotations"]["ai.sovereign.io/placement-token"].encode())
    condition = dict(type="EnforcementReady", observedGeneration=leaf["Generation"], status="False")
    p["status"] = dict(conditions=[condition], attestation=copy.deepcopy(status))
    if not negative or issue == "grant":
        condition["status"] = "True"
        p["status"].update(appliedNodeName=leaf["Node"], appliedPolicyGeneration=leaf["Generation"],
                           appliedCgroupIDs=[str(cg)], evidenceMode="real", verificationStatus="Verified",
                           decision="active")
    if issue == "no-status":
        del p["status"]["attestation"]
    if issue == "altered-status":
        p["status"]["attestation"]["reason"] = "other"
    tpm = ec.generate_private_key(ec.SECP256R1())
    point = tpm.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    message = dict(Attestation=status, Issued=now, Node=leaf["Node"], KeyName=b["KeyName"])
    sig = tpm.sign(b"RuntimeGuard/owner-denial/v1\0"+gate.audit.wire(message), ec.ECDSA(hashes.SHA256()))
    rawsig = "".join("%064x" % x for x in utils.decode_dss_signature(sig))
    denial = gate.audit.wire(dict(Body=message, Signature=rawsig if issue!="bad-sig" else "0"*128))
    pins = dict(pod="agent", container="ct", boot=boot)
    ctr = dict(containerID="ct", restartCount=0, ready=True)
    snap = dict(ob=o, hub=False, mount="mount", btf=True, lsms=["bpf"],
                hooks=["lsm_exec","lsm_file_open","lsm_connect"], maps={"leaf":cg},
                agent=[dict(metadata=dict(uid="agent"), status=dict(containerStatuses=[ctr]))])

    def push(folder, items):
        if "owner-deny" not in items:
            require(set(items) == {"tpm.json","permit.json"})
            return
        stop = items["owner-deny"]
        if issue == "wrong-request":
            stop["body"]["uid"] = "other"
        api.keep(root/"owner-deny", stop)
        # Execute the generated handler's actual barrier against a private
        # directory, a held child identity and a software verifier.
        stub = dict(F=host, time=time, os=os,
                    hook=SimpleNamespace(wire=api.wire, observe=lambda _:ob, Ed25519PublicKey=ed25519.Ed25519PublicKey),
                    rt=SimpleNamespace(parse=json.loads, trusted_file=Path.read_bytes, require=require, re=api.re),
                    created=lambda *x:evidence)
        exec(compile(tree, "simulated-barrier", "exec"), stub)
        key = ckey.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
        try:
            stub["barrier"]([], b["Container"], dict(uid=uid, session=b["Session"], action="E10",
                                                    verifier_key=key, deadline=now+35))
        except SystemExit as exc:
            require(exc.code == 75)
        else:
            raise AssertionError("handler did not stop")

    def sh(cmd, **kw):
        if "systemd-run" in cmd:
            return api.wire(ready)
        if "owner-stopped" in cmd and "python3 -IB" not in cmd:
            return (root/"owner-stopped").read_bytes()
        require("python3 -IB" in cmd)
        rows = [dict(kind="exit", monotonic_ns=30, pid=pid, tid=pid, leaf=cg)]
        if not negative or issue == "unexpected-exec":
            rows.insert(0,dict(kind="exec", monotonic_ns=25, pid=pid, tid=pid, leaf=cg, filename="/usr/bin/python3.12"))
        result = dict(ready, end_ns=40, complete=True, withdrawn=True, leader_exits=1, recorded=len(rows),
                      generated=len(rows), exec_count=len(rows)-1, dropped=int(issue=="loss"))
        entries = {"attached.json":api.wire(dict(boot=boot,attached_ns=10)), "ready.json":api.wire(ready),
                   "result.json":api.wire(result), "events.jsonl":b"\n".join(map(api.wire,rows))}
        markers = {k:not negative for k in ("armed","oci-released","start-once")}
        markers.update({k:negative for k in ("owner-deny","owner-stopped")})
        return api.wire(dict(markers=markers, files={k:base64.b64encode(val).decode() for k,val in entries.items()}))

    def kub(cmd, **kw):
        if "logs ds/" in cmd:
            return b"RG_OWNER_DENIAL_V1 "+denial+b"\n"
        return api.wire(dict(items=[p]))

    a = SimpleNamespace(local=read, d=w, au=SimpleNamespace(gate=gate), path="/var/lib/runtimeguard-h0/test",
        pub=lambda _:v["VerifierKey"], ass=None, p1_t_public=point.hex(), p1_case=lambda:case,
        check_guard=lambda:None, session=b["Session"], kub=kub, sh=sh, push=push, cycle=cycle,
        verify_pending=lambda m,leaf: m["leaf"]==leaf, snapshot=lambda *args:snap)
    with patch.object(time,"time",return_value=now+.2), patch.object(time,"sleep"):
        api.held(a,w,o,ob)
        if negative:
            require(api.after_attestation(a,w,rec,pins,trust,statement,cycle))
        else:
            require(api.verify_policy(a,w,rec,pin)["allowed"])
            authorize(gate,w,statement,ob,pin,p,ckey,rkey,v["VerifierKey"],v["DecisionKey"])
        api.keep(w/"sample-1",dict(snap,maps=simulated_maps(cg,1)))
        api.keep(w/"sample-2",dict(snap,policies=[p],maps=simulated_maps(cg,int(negative and issue!="unexpected-map"))))
        cycle.secret = False
        if issue == "no-handoff":
            (w/"owner-launch/prepare.reply.json").unlink()
        require(api.finish(a,w) is negative)
        if issue in ("bad-reply", "bad-terminal"):
            f = w/("terminal-request.json" if negative else "owner-launch/prepare.reply.json")
            f.write_bytes(api.wire(dict(read(f), signature="0"*128)))
        def pub(k):
            return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
        result = replay.verify(w,case,gate,decision_key=v["DecisionKey"],assignment_key=v["VerifierKey"],
                     verifier_key=pub(ckey),release_key=pub(rkey),t_public=point.hex(),t_name=b["KeyName"],
                     agent_image=v["ExpectedAgent"])
        require(result["allowed"] is (not negative) and result["exec_observed"] is (not negative))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--controller", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        prepare(args.controller/"verified", root/"ctrl", root/"guest")
        sys.path.insert(0,str(root/"ctrl/H100-R5-20261217"))
        import preflight, continuity
        sys.path.insert(0,str(args.controller))
        import authority
        require(authority.gate is preflight)
        preflight.validate = lambda *a: validate_fixture(preflight,*a)
        body = ast.parse(api.handler((args.controller/"assets/handlerD3.py").read_bytes()))
        fn, = [f for f in body.body if isinstance(f,ast.FunctionDef) and f.name=="barrier"]
        tree = ast.Module(body=[fn],type_ignores=[])
        for case in range(2,8):
            w = root/str(case)
            w.mkdir()
            simulate(preflight,case,args.snapshots/str(case),tree,w)
            print("simulated controller",case,"pass")
        for issue in ("no-status","bad-sig","wrong-request","broker","grant","altered-status","unexpected-exec","loss",
                      "bad-reply","bad-terminal","no-handoff","unexpected-map"):
            w = root/issue
            w.mkdir()
            try:
                case = 3 if issue in ("bad-reply","no-handoff") else 6
                simulate(preflight,case,args.snapshots/str(case),tree,w,issue)
            except (ValueError,InvalidSignature,TimeoutError):
                print("rejected",issue)
            else:
                raise AssertionError(issue)


if __name__=="__main__":
    main()
