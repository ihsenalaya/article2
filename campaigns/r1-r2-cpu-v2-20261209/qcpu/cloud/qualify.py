"""Run one isolated CPU qualification. The lab and SSH trust must exist."""
import concurrent.futures as cf
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess as sp
import sys
import time

Q = Path(__file__).resolve().parents[1]
TOOLS = Path(os.environ["QCPU_BIN"]).resolve()
LAB = Path(os.environ["QCPU_LAB"]).resolve()
PILOT = "runtimeguard-pilot"
CP = "runtimeguard-control-plane"
WORKERS = ["runtimeguard-worker-a", "runtimeguard-worker-b"]
TARGET = "/validation/pilot.txt"
CONTROL = "/validation/allowed.txt"
TEXT = "RuntimeGuard Azure policy fixture\n"
K = "./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign"
FIXTURE = json.loads((Q/"images.json").read_text())["busybox"]
os.umask(0o077)


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def write(p, data):
    if not isinstance(data, bytes):
        data = (json.dumps(data, indent=2)+"\n").encode()
    with p.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def ssh(host, cmd, body=None, check=True, timeout=100):
    argv = ["ssh","-F",str(LAB/"ssh_config"),"-o","ControlMaster=auto","-o","ControlPersist=80",
            "-o","ControlPath="+str(LAB/("cpu-"+host)),host,cmd]
    p = sp.run(argv, input=body or b"", capture_output=True, timeout=timeout)
    if check and p.returncode:
        # Keep diagnostics in the private session tree only.
        write(LAB/("diagnostic-"+str(time.time_ns())), p.stderr)
        raise RuntimeError(f"{host} command failed ({p.returncode}): "+cmd[:75])
    return p


def remote(cmd, **kw):
    return ssh(PILOT, cmd, **kw).stdout


def kub(cmd, body=None):
    return remote(K+" "+cmd, body=body)


def clock(host):
    synced = ssh(host,"timedatectl show -p NTPSynchronized --value").stdout.strip().decode()
    samples = []
    for _ in range(12):
        start = time.monotonic_ns()
        t1 = time.time_ns()
        stamp = ssh(host,"date -u +%s%N").stdout
        t4 = time.time_ns()
        elapsed = time.monotonic_ns()-start
        samples.append([t1,int(stamp),t4,elapsed])
    return dict(host=host,synchronized=synced,samples=samples)


def collect_clocks(out):
    hosts = [PILOT,CP,*WORKERS]
    with cf.ThreadPoolExecutor(4) as pool:
        write(out,list(pool.map(clock,hosts)))


def wait_for(fn, timeout, reason):
    until = time.monotonic()+timeout
    while time.monotonic()<until:
        if fn():
            return
        time.sleep(1)
    raise RuntimeError(reason)


def get_keys(name):
    p = LAB/(name+".keys.json")
    require(p.stat().st_mode & 0o077 == 0,"Invalid permissions")
    return json.loads(p.read_bytes())


def fixture(name,host,ns):
    return dict(apiVersion="v1",kind="Pod",metadata=dict(name=name,namespace=ns),
        spec=dict(nodeName=host,restartPolicy="Never",automountServiceAccountToken=False,
          terminationGracePeriodSeconds=1,activeDeadlineSeconds=360,
          volumes=[dict(name="fixture",emptyDir={})],
          containers=[dict(name="fixture",image=FIXTURE,
            volumeMounts=[dict(name="fixture",mountPath="/validation")],
            command=["sh","-ec",'printf "%s" "$FIXTURE" > '+TARGET+'; cp '+TARGET+' '+CONTROL+'; exec sleep 350'],
            env=[dict(name="FIXTURE",value=TEXT)])]))


def observe(scope, name, path):
    results = {}
    for label,cmd in [("probe","/tmp/lsm-probe --op=file --target="+path),("witness","cat "+path)]:
        t = time.time_ns()
        start = time.monotonic_ns()
        r = ssh(PILOT,f"{K} {scope} exec {name} -- {cmd}",check=False)
        results[label] = dict(start_utc_ns=t,elapsed_ns=time.monotonic_ns()-start,exit=r.returncode,
                              stdout=r.stdout.decode(),stderr=r.stderr.decode())
    return results


def arm(host,out):
    d = out/host
    d.mkdir()
    name = "qcpu-"+secrets.token_hex(7)
    ns = "run-"+name
    scope = "-n "+ns
    base = "/var/tmp/"+name
    key = get_keys(host)["PUBLIC_KEY_HEX"]
    write(d/"public.hex",(key+"\n").encode())
    write(d/"scope.json",dict(node=host,name=name,namespace=ns))
    kub("create namespace "+ns)
    kub("create -f -",json.dumps(fixture(name,host,ns)).encode())
    kub(f"{scope} wait --for=condition=Ready pod/{name} --timeout=70s")
    pod = json.loads(kub(f"{scope} get pod {name} -ojson"))
    uid = pod["metadata"]["uid"]
    image = pod["status"]["containerStatuses"][0]["imageID"]
    require(image==FIXTURE and pod["spec"]["nodeName"]==host,"Unexpected fixture")
    write(d/"pod.json",dict(uid=uid,node=host,image=image))
    kub(f"{scope} exec -i {name} -- sh -ec 'cat >/tmp/lsm-probe && chmod 755 /tmp/lsm-probe'",
        (TOOLS/"lsm-probe").read_bytes())
    before = observe(scope,name,TARGET)
    write(d/"before.json",before)
    require(before["witness"]["stdout"]==TEXT and json.loads(before["probe"]["stdout"])["success"],
            "Baseline not readable")
    remote(f"mkdir -m 755 {base} && sudo -n install -d -o nobody -g nogroup -m 755 {base}/output")
    for f in [TOOLS/"collect-evidence",TOOLS/"verify-evidence",Q.parent/"scripts/appraise_evidence.py",
              Q.parent/"scripts/follow_evidence.py",d/"public.hex"]:
        remote(f"cat > {base}/{f.name} && chmod 755 {base}/{f.name}",body=f.read_bytes())
        require(remote(f"sha256sum {base}/{f.name}").split()[0].decode()==hashlib.sha256(f.read_bytes()).hexdigest(),
                "Transfer hash mismatch")
    context = shlex.quote(kub("config current-context").decode().strip())
    launched = []
    streams = dict(policy="policy.jsonl",evidence="evidence.jsonl",verdicts="output/verdicts.jsonl")
    def capture(label):
        return remote(f"cat {base}/{streams[label]}")
    def verdicts():
        return [json.loads(x) for x in capture("verdicts").splitlines(keepends=True)
                if x.endswith(b"\n") and b'"appraised"' in x and b'"appraisal"' in x]
    def instance():
        return remote(f"systemctl show {name}-verify.service -p InvocationID --value").decode().strip()
    prefix = {}
    try:
        for resource,namespace in [("policy",ns),("evidence","aiops-system")]:
            unit = name+"-"+resource
            remote(f"sudo -n systemd-run --unit={unit} --uid=rgpilot --working-directory=/home/rgpilot "
                   f"{base}/collect-evidence --kubeconfig .kube/runtimeguard-campaign --context {context} "
                   f"--namespace {namespace} --resource {resource} --name {name} --duration 240s "
                   f"--out {base}/{resource}.jsonl")
            launched.append(unit)
        for resource in ("policy","evidence"):
            path = base+"/"+streams[resource]
            wait_for(lambda: ssh(PILOT,f"grep -q WATCH_OPEN {path}",check=False).returncode==0,
                     15,"Watch did not open")
            remote("chmod 644 "+path)
        remote(f"sudo -n systemd-run --unit={name}-verify --uid=nobody --property=ProtectHome=yes "
               f"--property=NoNewPrivileges=yes --property=PrivateNetwork=yes --property=UMask=0022 "
               f"--property=RemainAfterExit=yes /usr/bin/python3 -B {base}/follow_evidence.py "
               f"--policy {base}/policy.jsonl --evidence {base}/evidence.jsonl --policy-namespace {ns} "
               f"--duration 260 --verifier {base}/verify-evidence --public-key-file {base}/public.hex "
               f"--out {base}/output/verdicts.jsonl")
        wait_for(lambda: ssh(PILOT,f"grep -q live_verifier_started {base}/output/verdicts.jsonl",
                             check=False).returncode==0,15,"No live verifier")
        issuer = get_keys("scheduler")
        decision = sp.check_output([TOOLS/"mint-test-decision","--name="+name,"--namespace="+ns,
                    "--target-name="+name,"--pod-uid="+uid,"--node-identity="+host,
                    "--exec-enforcement-mode=enforce","--exec-default-action=allow",
                    "--file-default-action=allow","--file-denied-paths="+TARGET,"--network-default-action=allow"],
                    env=dict(os.environ,TRUST_ANCHOR_PRIVATE_KEY_HEX=issuer["PRIVATE_KEY_HEX"]))
        kub("create -f -",decision)
        kub(f"{scope} patch aiplacementdecision {name} --subresource=status --type=merge -p "+
            shlex.quote('{"status":{"decision":"allow"}}'))
        wait_for(lambda:kub(f"{scope} get runtimesecuritypolicy {name} --ignore-not-found -o name").strip(),
                 25,"No policy")
        kub(f"{scope} wait --for=condition=EnforcementReady runtimesecuritypolicy/{name} --timeout=65s")
        policy = json.loads(kub(f"{scope} get runtimesecuritypolicy {name} -ojson"))
        write(d/"applied.json",policy)
        s = policy["status"]
        require(s["appliedNodeName"]==host and s["evidenceMode"]=="real" and s["appliedCgroupIDs"] and
                s["appliedPolicyGeneration"]==policy["metadata"]["generation"] and s["verificationStatus"]=="Verified"
                and policy["spec"]["binding"]["podUID"]==uid and s["decision"]=="active"
                and policy["spec"]["enforcementMode"]=="enforce" and
                policy["spec"]["fileAccess"]["deniedPathPrefixes"]==[TARGET],"Binding mismatch")
        print(host,"policy ready",flush=True)
        wait_for(lambda:any(x["verdict"]["valid"] and x["verdict"]["authorized_and_compliant"]
                            for x in verdicts()),65,"Positive receipt unavailable")
        invocation = instance()
        for label in streams:
            prefix[label]=capture(label)
        write(d/"checkpoint.json",dict(service=invocation,
              streams={l:dict(size=len(data),sha256=hashlib.sha256(data).hexdigest()) for l,data in prefix.items()}))
        # Disconnect this export reader only. The two collectors and verifier continue.
        reader=sp.Popen(["ssh","-F",str(LAB/"ssh_config"),PILOT,
                         f"timeout 10 tail -n +1 -f {base}/output/verdicts.jsonl"],stdout=sp.PIPE)
        try:
            require(reader.stdout.readline().endswith(b"\n"),"No export stream")
        finally:
            reader.terminate()
            reader.wait(timeout=12)
        require(invocation and instance()==invocation,"Verifier restarted")
        write(d/"resume.json",dict(service=invocation,reader_exit=reader.returncode))
        write(d/"protected.json",observe(scope,name,TARGET))
        write(d/"allowed.json",observe(scope,name,CONTROL))
        print(host,"effects recorded",flush=True)
        wait_for(lambda:any(x.get("conformance")=="violation" for x in verdicts()),75,"No violation receipt")
    finally:
        for unit in launched:
            ssh(PILOT,"sudo -n systemctl stop "+unit,check=False)
        if launched:
            for _ in range(12):
                if ssh(PILOT,f"grep -q journal_summary {base}/output/verdicts.jsonl",check=False).returncode==0:
                    break
                time.sleep(1)
            for label,path in streams.items():
                if ssh(PILOT,"test -s "+base+"/"+path,check=False).returncode==0:
                    write(d/(label+".jsonl"),capture(label))
    print(host,"exported",flush=True)


def main(out):
    out.mkdir(mode=0o700)
    trust=kub("-n aiops-system get configmap attestation-scheduler-public-key -o jsonpath='{.data.publicKeyHex}'")
    require(trust.decode().strip()==get_keys("scheduler")["PUBLIC_KEY_HEX"],"Signer mismatch")
    require(len({get_keys(n)["PUBLIC_KEY_HEX"] for n in WORKERS})==2,"Distinct pins required")
    collect_clocks(out/"start.json")
    try:
        with cf.ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda n:arm(n,out),WORKERS))
    finally:
        collect_clocks(out/"end.json")


if __name__=="__main__":
    with (LAB/"qualification.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        main(Path(sys.argv[1]))
