from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import time

root, script = map(Path, sys.argv[1:])
session = root / "runtimeguard"
qualification = session / "qualification"
for _ in range(150):
    if (session / "session.json").exists():
        raise SystemExit("The campaign session ended before clock calibration")
    if (qualification / "qualification-nodes.json").exists():
        break
    time.sleep(2)
else:
    raise SystemExit("The archived workers did not become ready in the calibration window")

def ssh(node, command, *, body=None, timeout=16):
    return subprocess.run(["ssh","-F",str(session/"ssh_config"),node,command], input=body,
                          capture_output=True, check=True, timeout=timeout).stdout

def install(node):
    scratch = ssh(node, "mktemp -d /tmp/runtimeguard-private-clock.XXXXXXXXXX").decode().strip()
    if not re.fullmatch(r"/tmp/runtimeguard-private-clock\.[A-Za-z0-9]{10}", scratch):
        raise ValueError("unexpected private clock directory")
    ssh(node, f"cat > {scratch}/probe.py", body=script.read_bytes())
    return scratch

pilot = "runtimeguard-pilot"
nonce = secrets.token_hex(8)
nodes = {"runtimeguard-control-plane":"10.44.1.10","runtimeguard-worker-a":"10.44.1.20",
         "runtimeguard-worker-b":"10.44.1.21"}
pilot_work = install(pilot)

def calibrate(item):
    node, address = item
    scratch = install(node)
    argv=shlex.join(["python3",f"{scratch}/probe.py","--address",address,"--nonce",nonce,"--listen"])
    ssh(node, f"nohup {argv} </dev/null >{scratch}/endpoint.json 2>{scratch}/stderr &")
    port=json.loads(ssh(node, f'test -s {scratch}/endpoint.json || sleep 1; cat {scratch}/endpoint.json'))["port"]
    argv=shlex.join(["python3",f"{pilot_work}/probe.py","--address",address,"--nonce",nonce,"--port",str(port)])
    started=(qualification/"tetragon/reference-start.json").exists()
    data=ssh(pilot,argv,timeout=22)
    ended=(qualification/"tetragon/reference-start.json").exists()
    return {"node":node,"workload_created_before_probes":started,"workload_created_after_probes":ended,
            "samples":[json.loads(line) for line in data.splitlines()]}

with ThreadPoolExecutor(max_workers=3) as pool:
    tasks=[pool.submit(calibrate,item) for item in nodes.items()]
    rows=[]
    for node, task in zip(nodes,tasks):
        try:
            rows.append(task.result())
        except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
            rows.append({"node":node,"error":type(error).__name__,"detail":str(error)})
(root/"private-clock-brackets.json").write_text(json.dumps({"reference":pilot,"observations":rows},indent=2)+"\n")
