"""Local-only D/P/T rehearsal. Signing is delegated to a private Transit mount."""
import base64,copy,json,os,re,subprocess,sys,time
from pathlib import Path
from lab_bao import HERE,check,digest,environment,ephemeral
R5=HERE.parent/"H100-R5-20261217"
sys.path.insert(0,str(R5))
import preflight,run,audit,integration
from audit import wire
ROOT=HERE.parents[3]

def invoke(cmd,cwd,env,data=None,negative=False):
    p=subprocess.run(cmd,cwd=cwd,env=env,input=data,capture_output=True,timeout=60)
    if negative:
        check(p.returncode!=0,"negative case accepted")
    elif p.returncode:
        # Never forward a service response or signed bytes to public logs.
        raise RuntimeError("local command failed: "+Path(cmd[0]).name+" code "+str(p.returncode))
    return p.stdout

def run_linux(work,binpath):
    bins=json.loads((binpath/"build.json").read_bytes())
    for name in ("decision","controller","worker","report","agent","gpu"):
        check(digest(binpath/name)==bins[name],"binary drift")
    env=dict(environment(work),RG_R4_FIXTURES=str(work),RG_R5_FIXTURES=str(work))
    def native(name,cwd,pattern,expected):
        out=invoke([binpath/name,"-test.v","-test.run",pattern],ROOT/cwd,env)
        rows=re.findall(rb"^--- PASS: ([^ ]+) ",out,re.M)
        check(len(rows)==expected and b"--- SKIP:" not in out and b"\nPASS" in out,"native test coverage")
        return [r.decode() for r in rows],out
    agent,_=native("agent","ebpf-agent/cmd/agent",
        "^Test(MarkPolicy|EmitEvidence|Accumulator|LeafCleanup|LocalNodeKeys|SignedPolicy|Invalidation|SigningSource)",18)
    print("18 Linux agent tests passed",flush=True)
    stats=dict(agent_tests=sorted(agent),opa_rejections=[],transit_signatures=[],native_rejections=[],
               scoped_transit_forbidden=["rotate","export"],sensitive_data_saved=False)
    (work/"agent").write_text(run.AGENT)
    pins={}
    with ephemeral(work) as bao:
        (work/"public").write_text(bao.public)
        stats["openbao"]=invoke([work/"bao","version"],work,env).decode().splitlines()[0]
        stats["opa"]=invoke([work/"opa","version"],work,env).decode().splitlines()[0]
        for arm in ("grant","withhold"):
            now=int(time.time())
            d,pin=run.prepare(arm,now)
            pins[arm]=pin
            def permitted(candidate):
                query=dict(scope="local-cpu-fixture",arm=arm,pinned=d,decision=candidate,
                           assignment=pin["leaf"]["AssignmentSHA256"],now=int(time.time()))
                reply=invoke([work/"opa","eval","--format=raw","--stdin-input",
                    "-d",HERE/"fixture.rego","data.hcpu.allow"],work,env,wire(query))
                check(reply.strip() in (b"true",b"false"),"indeterminate OPA response")
                return reply.strip()==b"true"
            for name in ("mode","device","assignment","uid","port","expired"):
                bad=copy.deepcopy(d)
                if name=="mode":bad["exec_policy_request"]["enforcement_mode"]="audit"
                if name=="device":bad["gpu_access_request"]["allowed_device_paths"].append("/dev/nvidia1")
                if name=="assignment":bad["gpu_access_request"]["assignment_sha256"]="0"*64
                if name=="uid":bad["pod_uid"]="not-the-target"
                if name=="port":bad["network_policy_request"]["allowed_ports"].append(32181)
                if name=="expired":bad["expires_at"]=now-1
                check(not permitted(bad),"OPA accepted drift")
                stats["opa_rejections"].append(arm+"-"+name)
            check(permitted(d),"OPA rejected approved fixture")
            (work/(arm+".leaf")).write_bytes(wire(pin["leaf"]))
            (work/"input").write_bytes(wire(d,True))
            cmd=[binpath/"decision","-payload",work/"input","-key-version","1"]
            request=audit.load(invoke(cmd+["-action","input"],work,env))
            check(audit.load(base64.b64decode(request["input"],validate=True))==d,"native encoding drift")
            reply=bao.sign(request)
            sig=reply["data"]["signature"]
            stats["transit_signatures"].append(dict(arm=arm,prefix=sig.rsplit(":",1)[0]))
            def assemble(data,key,negative=False):
                (work/"reply").write_bytes(wire(data))
                return invoke(cmd+["-action","assemble","-public-key-hex",key,"-signature-file",work/"reply"],
                              work,env,negative=negative)
            raw=assemble(reply,bao.public)
            (work/(arm+".token")).write_bytes(raw)
            tok=audit.load(raw)
            tok["payload"]["gpu_access_request"]["assignment_sha256"]="f"*64
            (work/(arm+".tampered")).write_bytes(wire(tok))
            assemble(reply,"0"*64,True)
            assemble({"data":{"signature":sig.replace(":v1:",":v2:")}},bao.public,True)
            (work/"input").write_bytes(wire(dict(d,decision_nonce="different-context")))
            assemble(reply,bao.public,True)
            stats["native_rejections"] += [arm+"-"+k for k in ("key","version","changed-payload")]
            print("OPA and OpenBao accepted",arm,"and rejected the negative controls",flush=True)
    # Signer has exited. No private signing credentials reach the worker.
    native("controller","operator/internal/controller","^TestR4Operator$",1)
    native("worker","ebpf-agent/internal/trustverify","^TestR4Worker$",1)
    _,reports=native("report","operator/cmd/verify-evidence","^TestR4Report$",1)
    # Same native D/P artifacts. Assignment statements are synthetic and expire after 15 seconds.
    integration.prepare(work)
    _,grants=native("gpu","ebpf-agent/internal/gpugate","^Test(AssignmentFreshness|SignedApplication)$",2)
    stats["assignment_cases"]=sorted(x.decode() for x in re.findall(rb"--- PASS: (TestSignedApplication/[^ ]+) ",grants))
    check(len(stats["assignment_cases"])==34,"GPU plan checks")
    stats["signed_simulated_reports"]={}
    for arm,pin in pins.items():
        spec=audit.load((work/(arm+".spec")).read_bytes())
        audit.verify((work/(arm+".token")).read_bytes(),spec,bytes.fromhex((work/"public").read_text()),pin,int(time.time()))
        check(audit.map_check(spec,pin["leaf"],audit.load((work/(arm+".plan")).read_bytes()))==(arm=="grant"),
              "wrong target rights")
        wanted=(arm+" signature valid=true authorized_and_compliant="+str(arm=="grant").lower()).encode()
        check(wanted in reports,"unexpected verdict")
        stats["signed_simulated_reports"][arm]=dict(valid=True,authorized_and_compliant=(arm=="grant"))
    return stats
