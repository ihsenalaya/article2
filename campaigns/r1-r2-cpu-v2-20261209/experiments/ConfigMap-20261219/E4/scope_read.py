"""An unprivileged node-local identity observation, limited to named study containers."""
import json
import os
from pathlib import Path
import re
import socket
import sys
import time


def collect(request):
    host = socket.gethostname()
    if host != request["node"] or host not in ("runtimeguard-worker-a", "runtimeguard-worker-b"):
        raise ValueError("observer node")
    base = Path("/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice")
    result = dict(node=host,boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                  clock="CLOCK_MONOTONIC", begin_ns=time.monotonic_ns(), entries=[])
    for item in request["items"]:
        uid, cid = item["uid"], item["cid"]
        if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
            raise ValueError("Pod UID")
        if not re.fullmatch(r"containerd://[a-f0-9]{64}", cid):
            raise ValueError("container identity")
        parent = base / ("kubepods-besteffort-pod"+uid.replace("-","_")+".slice")
        path = parent / ("cri-containerd-"+cid.split("//")[1]+".scope")
        row = dict(**item, at_ns=time.monotonic_ns(), path=str(path))
        try:
            row.update(parent_id=parent.stat().st_ino, leaf_id=path.stat().st_ino)
            row["populated"] = "populated 1" in (path/"cgroup.events").read_text().splitlines()
        except OSError as exc:
            row["errno"] = exc.errno
        row["until_ns"] = time.monotonic_ns()
        result["entries"].append(row)
    result["end_ns"] = time.monotonic_ns()
    return result


if __name__ == "__main__":
    print(json.dumps(collect(json.load(sys.stdin))))
