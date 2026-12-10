"""Run the amended direct fixtures' positive phase with two concurrent roles on kind."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
CAMP = HERE.parent.parent
ROOT = CAMP.parent.parent
sys.path.insert(0, str(CAMP / "azure"))
import qualify_mixed_roles as fixtures
from replay_tetragon_fixture_attribution import epoch_ns

args = argparse.ArgumentParser(description=__doc__)
args.add_argument("--kubeconfig", required=True)
args.add_argument("--out", type=Path, required=True)
opt = args.parse_args()
out = opt.out
out.mkdir(exist_ok=True)
if (out / "attempt-start.json").exists():
    raise FileExistsError(out)
kube = ["kubectl", "--kubeconfig", opt.kubeconfig, "--request-timeout=25s"]
def k(*args, body=None):
    cmd = subprocess.run([*kube, *args], input=body, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, timeout=100)
    if cmd.returncode:
        raise RuntimeError(cmd.stderr.decode())
    return cmd.stdout.decode()

def save(name, value):
    (out / name).write_text(json.dumps(value, indent=2) + "\n")

def start(pod, containers):
    doc = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": pod}, "spec": {
        "restartPolicy": "Never", "automountServiceAccountToken": False, "activeDeadlineSeconds": 180,
        "securityContext": {"runAsUser": 65534,"runAsGroup": 65534,"fsGroup":65534},
        "containers": containers,"volumes":[{"name":"fixture","emptyDir":{}}]}}
    save(pod+"-manifest.json", doc)
    k("create", "-f", "-", body=json.dumps(doc).encode())

def container(name, command):
    return {"name": name, "image":"python:3.10-alpine", "imagePullPolicy":"Never", "command": command,
            "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}},
            "volumeMounts":[{"name":"fixture","mountPath":"/validation"}]}

def run():
    context = k("config", "current-context").strip()
    if not context.startswith("kind-rg-direct-"):
        raise ValueError("Dedicated kind cluster context required")
    name = context.removeprefix("kind-")
    binary = (ROOT / "operator/bin/r1r2-g1-runner").read_bytes()
    expected = (CAMP / "azure/qualification-20261209/mixed-roles-20261210T0740Z/binary-sha256.txt").read_text().split()[0]
    digest = hashlib.sha256(binary).hexdigest()
    if digest != expected:
        raise ValueError("probe digest differs from the qualified pilot")
    save("attempt-start.json", {"context":context,"probe_sha256":digest})
    server = (CAMP / "scripts/record_tcp_effects.py").read_text()
    listeners = []
    for kind, port in fixtures.PORTS.items():
        spec = container(kind, ["python3","-c",server,"--bind","$(POD_IP)","--port",str(port),"--duration","175","--out","/tmp/accepts"])
        spec["env"] = [{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}}]
        listeners.append(spec)
    start("receiver", listeners)
    k("wait","--for=condition=Ready","pod/receiver","--timeout=65s")
    ip=k("get","pod","receiver","-o","jsonpath={.status.podIP}")
    fixtures.PILOT_IP=ip
    for kind, port in fixtures.PORTS.items():
        snapshot=k("exec","receiver","-c",kind,"--","cat","/tmp/accepts")
        if json.loads(snapshot.splitlines()[0])["local"] != [ip,port]:
            raise ValueError("listener bind mismatch")
    for role in fixtures.ROLES:
        pod="role-"+role
        start(pod,[container("fixture",["sh","-ec",fixtures.container_command(name,pod,role)])])
    for role in fixtures.ROLES:
        k("wait","--for=condition=Ready","pod/role-"+role,"--timeout=60s")
        k("exec","-i","role-"+role,"--","sh","-ec","cat > /tmp/g1-runner && chmod +x /tmp/g1-runner",body=binary)
    start_ns=int(k("exec","receiver","-c","allow","--","python3","-c","import time; print(time.time_ns())"))+5_000_000_000
    for role in fixtures.ROLES:
        k("exec","role-"+role,"--","sh","-ec",f"echo {start_ns} >/tmp/pending && mv /tmp/pending /tmp/before-start")

    marks={kind:[] for kind in fixtures.PORTS}
    windows=[]
    for role in fixtures.ROLES:
        pod="role-"+role
        k("exec",pod,"--","sh","-ec","for i in $(seq 1 25); do test ! -f /tmp/before-done || exit 0; sleep 1; done; exit 1")
        text=k("exec",pod,"--","cat","/tmp/before-attempts")
        (out/(pod+"-attempts.json")).write_text(text)
        rows=json.loads(text)
        status=json.loads(k("get","pod",pod,"-o","json"))
        save(pod+"-identity.json",{"uid":status["metadata"]["uid"],"node":status["spec"]["nodeName"],
                                  "image_id":status["status"]["containerStatuses"][0]["imageID"]})
        windows.append((epoch_ns(rows[0]["started_utc"]),epoch_ns(rows[-1]["finished_utc"])))
        effects={}
        for kind in fixtures.PORTS:
            effects[kind]={f:k("exec",pod,"--","cat","/tmp/before-"+f+"-"+kind+suffix)
                for f,suffix in (("exec",""),("file",""))}
            effects[kind]["read_exit"]=k("exec",pod,"--","cat","/tmp/before-file-"+kind+".exit").strip()
            effects[kind]["read_error"]=k("exec",pod,"--","cat","/tmp/before-file-"+kind+".stderr")
        save(pod+"-effects.json",effects)
        observations={(row["op"],row["condition"]):row for row in rows}
        assert len(rows)==len(observations)==6
        for cond,kind in zip(("allow","deny"),fixtures.ROLES[role]):
            got=effects[kind]
            assert got=={"exec":f"started-{kind}\n","file":fixtures.CONTENT[kind],"read_exit":"0","read_error":""}
            exec_row,file_row,net=(observations[op,cond] for op in ("exec","file","network"))
            assert all(row["success"] and not row["errno_is_eperm"] for row in (exec_row,file_row,net))
            assert exec_row["target"]==fixtures.EXEC[kind] and exec_row["execution_started"] and exec_row["exit_code"]==fixtures.EXIT_CODES[kind]
            assert file_row["target"]==fixtures.FILES[kind] and net["target"]==f"{ip}:{fixtures.PORTS[kind]}"
            marker=f"{name}-{pod}-before-{cond}-1"
            assert net["observation_id"]==marker and not net.get("observation_write_error")
            marks[kind].append(marker)
    for kind in fixtures.PORTS:
        text=k("exec","receiver","-c",kind,"--","cat","/tmp/accepts")
        (out/("listener-"+kind+".jsonl")).write_text(text)
        obs=[json.loads(line) for line in text.splitlines()]
        assert sum(row["event"]=="accepted" for row in obs)==2
        assert Counter(row["observation_id"] for row in obs if row["event"]=="marker_received")==Counter(marks[kind])
    overlap=min(e for _,e in windows)-max(s for s,_ in windows)
    assert overlap>0
    return {"formal":False,"phase":"positive","verified":True,"roles":2,"direct_attempts":12,
            "tcp_receipts":4,"overlap_ns":overlap}

if __name__=="__main__":
    try:
        summary=run()
    except Exception as exc:
        save("attempt-error.json", {"type":type(exc).__name__,"detail":str(exc)})
        raise
    save("summary.json",summary)
    print(summary)
