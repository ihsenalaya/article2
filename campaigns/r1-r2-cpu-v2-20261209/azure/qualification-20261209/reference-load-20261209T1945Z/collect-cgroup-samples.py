import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

root, scripts = map(Path, sys.argv[1:])
session=root/"runtimeguard"
raw=session/"qualification"
for _ in range(260):
    if (session/"session.json").exists():
        raise SystemExit("The run ended before the workload identities were available")
    if (raw/"reference-workload-identities.json").exists():
        break
    time.sleep(2)
else:
    raise SystemExit("The workload identities did not become available")
ssh=["ssh","-F",str(session/"ssh_config"),"runtimeguard-worker-a"]
remote=subprocess.check_output([*ssh,"mktemp -d /tmp/runtimeguard-reference-cgroups.XXXXXXXXXX"],text=True,timeout=12).strip()
if not re.fullmatch(r"/tmp/runtimeguard-reference-cgroups\.[A-Za-z0-9]{10}",remote):
    raise SystemExit("Unexpected sampler path")
for source in (scripts/"sample_cgroup.py",scripts/"sample_reference_cgroups.py",raw/"reference-workload-identities.json"):
    subprocess.run([*ssh,f"cat > {remote}/{source.name}"],input=source.read_bytes(),timeout=20,check=True)
manifest=json.loads((raw/"reference-workloads.json").read_text())
args=manifest["items"][0]["spec"]["containers"][0]["args"]
common_start,= [int(arg.split("=")[1]) for arg in args if arg.startswith("--start-monotonic-ns=")]
until=common_start+240*1_000_000_000
command=shlex.join(["sudo","-n","python3",f"{remote}/sample_reference_cgroups.py","--identities",
                     f"{remote}/reference-workload-identities.json","--until-monotonic-ns",str(until)])
with (root/"workload-cgroups.jsonl").open("xb") as data, (root/"workload-cgroups.stderr").open("xb") as errors:
    run=subprocess.run([*ssh,command],stdout=data,stderr=errors,timeout=320,check=False)
(root/"workload-cgroups-exit.txt").write_text(f"{run.returncode}\n")
