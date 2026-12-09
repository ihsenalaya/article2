"""Measure four state-only wall-clock brackets before the pilot workload."""
from pathlib import Path
import json
import re
import subprocess
import sys
import time

root=Path(sys.argv[1])
session=root/"runtimeguard"
qualification=session/"qualification"
for _ in range(110):
    if (session/"session.json").exists():
        raise SystemExit(2)
    if (qualification/"qualification-nodes.json").exists():
        break
    time.sleep(2)
else:
    raise SystemExit(2)

nodes=("runtimeguard-pilot","runtimeguard-control-plane","runtimeguard-worker-a","runtimeguard-worker-b")
brackets=[]
for cycle in range(1,4):
    for node in nodes:
        before_wall = time.time_ns()
        before_monotonic = time.monotonic_ns()
        try:
            result = subprocess.run(
                ["ssh","-F",str(session/"ssh_config"),node,"date -u +%s%N"],
                capture_output=True,text=True,timeout=8,
            )
        except subprocess.TimeoutExpired:
            brackets.append({"cycle":cycle,"node":node,"status":"timeout"})
            continue
        after_monotonic = time.monotonic_ns()
        after_wall = time.time_ns()
        if result.returncode or not re.fullmatch(r"[0-9]{18,20}", result.stdout.strip()):
            brackets.append({"cycle":cycle,"node":node,"status":"invalid_remote_receipt"})
            continue
        remote = int(result.stdout.strip())
        delta = (after_wall-before_wall) - (after_monotonic-before_monotonic)
        brackets.append({"cycle":cycle,"node":node,"status":"observed",
                         "before_utc_ns":before_wall,"after_utc_ns":after_wall,
                         "remote_utc_ns":remote,"observer_elapsed_monotonic_ns":after_monotonic-before_monotonic,
                         "observer_clock_interval_difference_ns":delta,
                         "offset_lower_ns":remote-after_wall,"offset_upper_ns":remote-before_wall,
                         "fixture_created_before_sample":(qualification/"transition-fixture-create.json").exists()})
ntp={}
for node in nodes:
    try:
        result=subprocess.run(["ssh","-F",str(session/"ssh_config"),node,
                               "timedatectl show --property=NTPSynchronized --value"],
                              capture_output=True,text=True,timeout=8)
        value=result.stdout.strip()
        ntp[node]=value if result.returncode==0 and value in ("yes","no") else None
    except subprocess.TimeoutExpired:
        ntp[node]=None
(root/"clock-precheck.json").write_text(json.dumps({
    "formal":False,"observer":"WSL coordinator",
    "interpretation":"Individual request brackets conditional on no clock step during the request",
    "ntp_synchronized":ntp,"samples":brackets,
},indent=2)+"\n")
print("stored clock samples", len(brackets))
