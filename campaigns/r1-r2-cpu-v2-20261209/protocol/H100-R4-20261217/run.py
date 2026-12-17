"""Reproduce the two native derivations locally with one small process at a time."""
import base64,copy,hashlib,json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from audit import ROOT,IMAGE,MODEL,wire,digest,require,verify,map_check,load
REPO=ROOT.parents[3]
AGENT="fixture.invalid/test-agent@sha256:"+"a"*64
GPU="GPU-11111111-2222-3333-4444-555555555555"

def prepare(arm,now):
    target=dict(name="qwen-"+arm,namespace="lab")
    decision=dict(name="test-"+arm,namespace="lab")
    uid="lab-"+arm
    cgroup=901 if arm=="grant" else 902
    allocation=digest(dict(domain="SYNTHETIC",uid=uid,gpu=GPU,node="lab",cgroup=cgroup))
    leaf=dict(UID=uid,Node="lab",GPU=GPU,AssignmentSHA256=allocation,ImageDigest=IMAGE,
              ModelDigest=digest(MODEL),RuntimeClass="nvidia",PodSpecHash=digest(target),Cgroup=cgroup,Generation=7)
    body=dict(decision_id=decision["name"],decision_version=1,decision_epoch=1,decision_nonce="synthetic-"+arm,
              pod_uid=uid,pod_spec_hash=leaf["PodSpecHash"],image_digest=IMAGE,model_digest=digest(MODEL),
              node_identity="lab",gpu_identity=GPU,runtime_class="nvidia",evidence_hash="e"*64,policy_hash="c"*64,
              issued_at=now-1,expires_at=now+300,
              exec_policy_request=dict(enforcement_mode="enforce",default_action="deny",allowed_exec_paths=["/test/python"]),
              file_policy_request=dict(default_action="deny",allowed_file_paths=["/dev/null","/test/weights"]),
              network_policy_request=dict(default_action="deny",allowed_cidrs=["192.0.2.5/32"],allowed_ports=[443]),
              gpu_access_request=dict(assignment_sha256=allocation,allowed_device_paths=[
                "/dev/nvidiactl","/dev/nvidia-uvm"]+(["/dev/nvidia0"] if arm=="grant" else [])))
    return body,dict(leaf=leaf,agent=AGENT,decision=decision,target=target)

def run(tmp):
    env=dict(os.environ,GOPROXY="off",GOTOOLCHAIN="local",GOMAXPROCS="1",GOMEMLIMIT="128MiB",
             GOFLAGS="-mod=readonly -p=1",GOWORK="off",RG_R4_FIXTURES=str(tmp))
    def call(args,ok=True):
        p=subprocess.run(args,cwd=REPO,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=240)
        if ok and p.returncode:
            print(p.stdout.decode(errors="replace")[-1400:])
            raise RuntimeError("local command failed: "+str(args[0]))
        if not ok:require(p.returncode!=0,"negative case accepted")
        return p.stdout
    def write(name,data):
        (tmp/name).write_bytes(data)
        return str(tmp/name)
    def native(module,pkg,source,pattern):
        dest=REPO/module/pkg/"r4_gpu_overlay_test.go"
        require(not dest.exists(),"test file exists")
        overlay=write("overlay.json",wire({"Replace":{str(dest):str(ROOT/source)}}))
        data=call(["go","-C",module,"test","-count=1","-vet=off","-overlay",overlay,"-run",pattern,"-v","./"+pkg])
        names=re.findall(r"--- PASS: ([^ ]+) ",data.decode())
        require(names and not b"--- SKIP:" in data,"test missing or skipped")
        print(module,pkg,"passed",len(names),"including parent tests",flush=True)
        for line in data.decode().splitlines():
            if "SIMULATION ONLY:" in line:print(line.split("SIMULATION ONLY:")[1].strip())
        return sorted(names)
    exe=tmp/("gpu-decision.exe" if os.name=="nt" else "gpu-decision")
    print(call(["go","version"]).decode().strip(),flush=True)
    call(["go","-C","operator","build","-o",str(exe),"./cmd/gpu-decision"])
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes_raw()
    write("public",pub.hex().encode())
    write("agent",AGENT.encode())
    pins={}
    for arm in ("grant","withhold"):
        payload,pins[arm]=prepare(arm,int(time.time()))
        decision=write("input.json",wire(payload,True))
        write(arm+".leaf",wire(pins[arm]["leaf"]))
        cmd=[str(exe),"-payload",decision,"-key-version","3"]
        request=load(call(cmd+["-action","input"]))
        raw=base64.b64decode(request["input"],validate=True)
        require(load(raw)==payload and raw!=wire(payload,True) and request["key_version"]==3,"signed bytes")
        def assemble(data,prefix="openbao:v3:",ok=True):
            sig=prefix+base64.b64encode(key.sign(data)).decode()
            reply=write("signature.json",wire({"data":{"signature":sig}}))
            return call(cmd+["-action","assemble","-public-key-hex",pub.hex(),"-signature-file",reply],ok=ok)
        signed=assemble(raw)
        require(signed==assemble(raw,"vault:v3:"),"response prefix")
        assemble(wire(payload,True),ok=False)
        assemble(raw,"openbao:v4:",False)
        write(arm+".token",signed)
        tok=load(signed)
        tok["payload"]["gpu_access_request"]["assignment_sha256"]="f"*64
        write(arm+".tampered",wire(tok))
        print(arm,"native Go bytes accepted, sorted bytes and wrong key version rejected",flush=True)
    a=native("operator","internal/controller","controller_test.go.txt","^TestR4Operator$")
    b=native("ebpf-agent","internal/trustverify","agent_test.go.txt","^TestR4Worker$")
    c=native("operator","cmd/verify-evidence","evidence_test.go.txt","^TestR4Report$")
    require(len(a)==3 and len(b)==51 and len(c)==3,"test coverage changed")
    results={}
    for arm,pin in pins.items():
        spec=load((tmp/(arm+".spec")).read_bytes())
        plan=load((tmp/(arm+".plan")).read_bytes())
        raw=(tmp/(arm+".token")).read_bytes()
        verify(raw,spec,pub,pin,int(time.time()))
        effect=map_check(spec,pin["leaf"],plan)
        require(effect==(arm=="grant"),"target mismatch")
        changed=copy.deepcopy(spec)
        changed["deviceAccess"]["allowedDevicePaths"].append("/dev/nvidia1")
        for alteration in ["D","P","public","leaf","expired","assignment","hash"]:
            now=int(time.time())
            try:
                if alteration=="leaf":
                    map_check(spec,dict(pin["leaf"],Cgroup=31),plan)
                elif alteration=="hash":
                    bad=copy.deepcopy(plan)
                    bad["FileRules"][0]["PathHash"]+=1
                    map_check(spec,pin["leaf"],bad)
                else:
                    verify((tmp/(arm+".tampered")).read_bytes() if alteration=="D" else raw,
                        changed if alteration=="P" else spec,b"\0"*32 if alteration=="public" else pub,
                        dict(pin,leaf=dict(pin["leaf"],AssignmentSHA256="0"*64)) if alteration=="assignment" else pin,
                        now+360 if alteration=="expired" else now)
            except (InvalidSignature,ValueError):continue
            raise RuntimeError("negative external check accepted: "+alteration)
        results[arm]=dict(target_in_plan=effect,cgroup=plan["CgroupID"],enforce=plan["Config"]["EnforcementMode"],
                           negative_external_checks=7,paths=[r["Path"] for r in plan["FileRules"]])
    require(set(results["grant"]["paths"])-set(results["withhold"]["paths"])=={"/dev/nvidia0"} and
            set(results["withhold"]["paths"])<set(results["grant"]["paths"]),"different treatment")
    return dict(synthetic=True,observations=results,go_overlay_pass=a+b+c,openbao_service=False,
                live_enforcement=False,hardware_verified=False,may_start=False)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as work:
        result=run(Path(work))
    print("Both synthetic controls agree across adapter, operator, agent, Python and T verifier.")
    data=wire(result,True)+b"\n"
    if len(sys.argv)==2:
        with Path(sys.argv[1]).open("xb") as f:f.write(data)
    else:
        require(data==(ROOT/"evidence/results.json").read_bytes(),"replay drift")
        print("Exact normalized results match")
