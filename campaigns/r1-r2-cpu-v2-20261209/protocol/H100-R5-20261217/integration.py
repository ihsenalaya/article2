"""Temporary offline native D/P fixture and paired gate checks. No platform access."""
import copy,hashlib,json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import preflight as gate
import audit, run, test_preflight, startup, continuity
from audit import require, wire
from test_device_controls import Controls

REPO=gate.HERE.parents[3]

def public(key):
    return key.public_key().public_bytes_raw().hex()

def envelope(key,x):
    payload=wire(x)
    signature=key.sign(b"RuntimeGuard/GPU/assignment/v1\0"+payload).hex()
    return wire(dict(Body=x,Signature=signature))

def sample(tmp,arm,pin):
    spec=audit.load((tmp/(arm+".spec")).read_bytes())
    l=pin["leaf"]
    g=l["Generation"]
    return dict(token=(tmp/(arm+".token")).read_text(),paths=spec["deviceAccess"]["allowedDevicePaths"],
        policy=dict(metadata=dict(generation=g),spec=spec,
        status=dict(decision="active",verificationStatus="Verified",appliedPolicyGeneration=g,
            appliedNodeName=l["Node"],evidenceMode="real",appliedCgroupIDs=[str(l["Cgroup"])],
            conditions=[dict(type="EnforcementReady",status="True",observedGeneration=g)])))

def prepare(tmp):
    key=Ed25519PrivateKey.generate()
    pub=public(key)
    (tmp/"assignment.pub").write_text(pub)
    now=int(time.time())
    def pins(k):
        _,pin=run.prepare(k,now)
        pin["boot"]="test-boot"
        return pin
    records=Controls()
    records.setUp()
    both=("grant","withhold")
    ps={k:pins(k) for k in both}
    samples={}
    for arm in both:
        pin=ps[arm]
        rec=sample(tmp,arm,pin)
        spec=rec["policy"]["spec"]
        d=spec["derivation"]
        leaf=pin["leaf"]
        data=dict(Session="fixture",Boot=pin["boot"],Name="vllm",Container="f"*64,
            Binding="a"*64,Decision=d["decisionHash"],Policy=d["policyHash"],PID=88,
            Evidence="b"*64,Challenge="c"*64,KeyName="000b"+"a"*64,Issued=now,Expires=now+15,Leaf=leaf)
        for suffix,payload in [(".permit",data),(".expired",dict(data,Issued=now-20,Expires=now-5)),
                               (".no-nonce",dict(data,Challenge=""))]:
            (tmp/(arm+suffix)).write_bytes(envelope(key,payload))
        rec["observation"]=records.records[arm]
        rec["observation"]["facts"][0].update(decision_hash=d["decisionHash"],policy_hash=d["policyHash"])
        samples[arm]=rec
    return ps,samples,now

def linked(tmp,pins,samples,now):
    # Synthetic stand-in for the authenticated output of the platform verifier.
    # No hardware verdict or release is produced by these local tests.
    issuer=(tmp/"assignment.pub").read_text()
    decision=(tmp/"public").read_text()
    release=Ed25519PrivateKey.generate()
    outcome=[]
    for arm in ("grant","withhold"):
        permit=(tmp/(arm+".permit")).read_bytes()
        pin=pins[arm]
        leaf=pin["leaf"]
        proof=dict(Binding="a"*64,Challenge="c"*64,Evidence="b"*64,Session="fixture",
                   KeyName="000b"+"a"*64,Assignment=leaf["AssignmentSHA256"])
        proc=dict(pid=88,session="fixture",boot=pin["boot"],container_id="f"*64,
                  container_name="vllm",leaf=leaf["Cgroup"],process_start_ticks=77)
        host=dict(action="H0-device-"+("positive" if arm=="grant" else "negative"),
                  uid=leaf["UID"],model=leaf["ModelDigest"],image=leaf["ImageDigest"].split("@sha256:")[1],
                  release_key=public(release),assignment_key=issuer,decision_key=decision,
                  session="fixture",deadline=now+15)
        def correlate(evidence,obs):
            return continuity.correlate(permit,issuer,obs,pin,decision,evidence,samples[arm],now)
        def reply(request,timeout):
            bound=correlate(proof,request["observed"])
            # Simulated map and independent node observations for the hook protocol.
            bound["maps"]=hashlib.sha256((tmp/(arm+".plan")).read_bytes()).hexdigest()
            data=dict(binding=bound,request=request,action=host["action"],issued=now,expires=now+15,
                      assignment_key=issuer,decision_key=decision,nonce_consumed=request["stage"]=="confirm")
            data.update({k:True for k in ("provisional_deny","signed_d","verified_p","effective_enforce",
                "map_readback","agent_live","tpm_certified","assignment_verified","protected_shutdown",
                "immutable_model","cc_on","attestation_fresh","no_loss","native_hooks")})
            return dict(body=data,signature=release.sign(startup.DOMAIN+startup.wire(data)).hex())
        startup.wait_for_release(host,lambda:proc.copy(),reply,lambda:now+1)
        outcome.append(arm)
        for k in proof:
            try:correlate(dict(proof,**{k:"wrong"}),proc)
            except ValueError:outcome.append(arm+"-reject-"+k)
            else:raise RuntimeError("unrelated attestations")
        try:correlate(proof,dict(proc,pid=89))
        except ValueError:outcome.append(arm+"-reject-pid")
        else:raise RuntimeError("unrelated process")
    return outcome

def native(tmp):
    env=dict(os.environ,GOPROXY="off",GOTOOLCHAIN="local",GOMAXPROCS="1",GOMEMLIMIT="128MiB",
             GOFLAGS="-mod=readonly -p=1",GOWORK="off",RG_R5_FIXTURES=str(tmp))
    cmd=["go","-C","ebpf-agent","test","-count=1","-vet=off","-v","./internal/gpugate"]
    # Build first so the short assignment lifetime is never extended for compilation.
    exe=tmp/("test.exe" if os.name=="nt" else "test")
    subprocess.run(cmd[:-1]+["-c","-o",str(exe),cmd[-1]],check=True,env=env,cwd=REPO,timeout=300)
    pins,samples,now=prepare(tmp)
    checks=linked(tmp,pins,samples,now)
    r=subprocess.run([str(exe),"-test.v"],cwd=REPO,env=env,capture_output=True,timeout=30)
    if r.returncode:
        print(r.stdout.decode(errors="replace")[-1700:])
        raise RuntimeError("assignment test failed")
    names=sorted(re.findall(r"--- PASS: (TestSignedApplication/[^ ]+) ",r.stdout.decode()))
    require(len(names)==34 and b"SKIP" not in r.stdout,"native coverage")
    return pins,samples,now,names,checks

def exercise(tmp,pins,samples,now):
    body=test_preflight.fixture()
    base=samples["grant"]
    body.update(schema="rg-h100-enforce-v5",policy=base["policy"],token=base["token"],paths=base["paths"],
                device_test=samples,issued=now,deadline=now+15)
    p=pins["grant"]
    leaf=p["leaf"]
    d=body["policy"]["spec"]["derivation"]
    ctx=body["context"]
    ctx.update(session="fixture",uid=leaf["UID"],gpu=leaf["GPU"],leaf=leaf["Cgroup"],deadline=now+15,
        admission=p,decision_key=(tmp/"public").read_text(),control_pins=pins,
        observed_at={k:now for k in pins},control_hashes={k:audit.digest(samples[k]) for k in pins},
        decision_hash=d["decisionHash"],policy_hash=d["policyHash"],assignment_hash=leaf["AssignmentSHA256"])
    signing=Ed25519PrivateKey.generate()
    def check(b):
        msg=dict(body=b,signature=signing.sign(gate.canonical(b)).hex())
        return gate.validate(msg,public(signing),ctx,now,b["action"])
    # The live inventory gate remains independent. This synthetic exercise never dispatches.
    rejected=[]
    with patch.object(gate.h0,"resolved_stack",side_effect=test_preflight.simulated_stack):
        for action in ("H0-transformers","H0-vllm","E10"):
            result=check(dict(body,action=action,engine="transformers" if action=="H0-transformers" else "vllm"))
            require(result["preflight_consistent"] and not result["allocation_authorized"] and not result["key_release"],"offline boundary")
        for reason in ("rights","shadow","copied-hash","mode","leaf","signature","agent","device","vendor",
                       "lost","default","assignment","wrong-gpu","generation","revoked","release-without-hook"):
            b=copy.deepcopy(body)
            spec=b["policy"]["spec"]
            if reason=="rights":spec["deviceAccess"]["allowedDevicePaths"].pop()
            if reason=="shadow":spec["fileAccess"]["allowedPathPrefixes"].append("/dev/nvidia0")
            if reason=="copied-hash":spec["fileAccess"]["allowedPathPrefixes"].append("/tmp/change")
            if reason=="mode":spec["enforcementMode"]="audit"
            if reason=="leaf":b["policy"]["status"]["appliedCgroupIDs"].append("999")
            if reason=="signature":b["token"]=b["token"].replace("nvidia0","nvidia9")
            if reason=="agent":b["agent_live"]=False
            if reason=="device":b["device_test"]["withhold"]["observation"]["facts"][0]["sys_ret"]=7
            if reason=="vendor":spec["deviceAccess"]["vendor"]="other"
            if reason=="lost":b["no_trace_loss"]=False
            if reason=="default":spec["deviceAccess"]["defaultAction"]="allow"
            if reason=="assignment":spec["binding"]["gpuAssignmentHash"]="0"*64
            if reason=="wrong-gpu":spec["binding"]["gpuIdentity"]="GPU-wrong"
            if reason=="generation":b["policy"]["metadata"]["generation"]+=1
            if reason=="revoked":b["policy"]["status"]["decision"]="revoked"
            if reason=="release-without-hook":b["hook_mandatory"]=False
            try:check(b)
            except (InvalidSignature,ValueError):rejected.append(reason)
            else:raise ValueError("unexpected pass "+reason)
    return rejected

def main():
    with tempfile.TemporaryDirectory() as work:
        tmp=Path(work)
        result=run.run(tmp)
        require(result==json.loads((gate.R4/"evidence/results.json").read_bytes()),"R4 reference divergence")
        ps,samples,now,names,checks=native(tmp)
        rejected=exercise(tmp,ps,samples,now)
        return dict(synthetic=True,hardware=False,live_agent=False,assignments=names,oci_evidence=checks,
                    policy_rejections=rejected,accepted_profiles=["H0-transformers","H0-vllm","E10"],
                    historical_paired_output_identical=True,may_start=False)

if __name__=="__main__":
    result=main()
    print("Paired R4 replay identical. 34 assignment cases, 3 profile checks and 16 negative controls passed.")
    if len(sys.argv)==2:
        with Path(sys.argv[1]).open("xb") as f:f.write(wire(result,True)+b"\n")
    else:
        require(result==json.loads((gate.HERE/"evidence/integration.json").read_bytes()),"R5 replay drift")
