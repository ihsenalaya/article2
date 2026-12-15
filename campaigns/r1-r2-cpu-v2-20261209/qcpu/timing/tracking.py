"""Supplemental local Chrony diagnostics. Source names and identifiers excluded at collection."""
import json
import subprocess as sp
import time

for i in range(90):
    start = time.monotonic_ns()
    wall = time.time_ns()
    command = sp.run(["chronyc","-c","tracking"],stdout=sp.PIPE,text=True,timeout=3)
    print(json.dumps(dict(index=i,start=start,utc=wall,end=time.monotonic_ns(),exit=command.returncode,
                          tracking=command.stdout.strip().split(",")[2:])),flush=True)
    time.sleep(5)
