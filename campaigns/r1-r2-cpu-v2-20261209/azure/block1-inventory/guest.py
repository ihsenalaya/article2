"""Read selected Block 1 runtime identities and kernel settings on the campaign VMs."""
import json
from pathlib import Path
import platform
import socket
import subprocess
import time

def command(*args):
    return subprocess.check_output(args, text=True, timeout=15)

def inspect(node):
    if node == "runtimeguard-pilot":
        base = Path("/home/rgpilot")
        pods = json.loads(command(str(base / "bin/kubectl"), "--kubeconfig", str(base / ".kube/runtimeguard-campaign"),
                                  "get", "pods", "-A", "-o", "json"))["items"]
        components = []
        for pod in pods:
            for c in pod["status"].get("containerStatuses", []):
                if c["name"] in ("manager", "agent", "calico-node", "calico-kube-controllers"):
                    components.append({"node": pod["spec"]["nodeName"], "name": c["name"], "image_id": c["imageID"],
                                       "ready": c["ready"], "namespace": pod["metadata"]["namespace"]})
        if not any(c["name"] == "manager" and c["ready"] and c["image_id"] for c in components):
            raise ValueError("manager image identity pending")
        return {"components": components}
    if node == "runtimeguard-control-plane":
        return {"kubelet": command("kubelet", "--version").strip(),
                "containerd": command("containerd", "--version").strip()}
    if node not in ("runtimeguard-worker-a", "runtimeguard-worker-b"):
        raise ValueError("unexpected worker")
    tool = "/usr/sbin/bpftool"
    links = json.loads(command(tool, "-j", "link", "show"))
    programs = json.loads(command(tool, "-j", "prog", "show"))
    linked = {l["prog_id"] for l in links if l.get("attach_type") == "lsm_mac"}
    active = [p for p in programs if p["id"] in linked and p.get("name") in ("lsm_exec", "lsm_file_open", "lsm_connect")]
    if {p["name"] for p in active} != {"lsm_exec", "lsm_file_open", "lsm_connect"}:
        raise ValueError("expected RuntimeGuard attachments pending")
    maps = json.loads(command(tool, "-j", "map", "show"))
    ids = {i for p in active for i in p.get("map_ids", [])}
    selected = [{k: m[k] for k in ("id", "name", "type", "max_entries")} for m in maps if m["id"] in ids]
    if not any(m["name"] == "events" and m["type"] == "ringbuf" for m in selected):
        raise ValueError("attached event ring unavailable")
    return {"lsm": Path("/sys/kernel/security/lsm").read_text().strip(),
            "cgroup_fs": command("stat", "-fc", "%T", "/sys/fs/cgroup").strip(),
            "programs": [{k:p[k] for k in ("name","id","map_ids")} for p in active], "maps": selected}

node = socket.gethostname().split(".")[0]
deadline = time.monotonic() + 120
while True:
    try:
        info = inspect(node)
        print("RG_INVENTORY " + json.dumps({"node":node,"kernel":platform.release(),**info}, separators=(",",":")))
        break
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        if time.monotonic() >= deadline:
            raise
        time.sleep(4)
