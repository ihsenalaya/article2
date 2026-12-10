#!/usr/bin/env python3
"""Exercise the actual resource collectors in a dedicated local kind cluster."""
import argparse
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

from replay_node_resources import NS, ROLES

HERE = Path(__file__).resolve().parent
SCOPE = Path("/sys/fs/cgroup")


def run(*argv):
    return subprocess.check_output(argv, text=True, timeout=30).strip()


def node_command(node, *args):
    return run("docker", "exec", node, *args)


def cgroup(node, path):
    if not path.startswith("/") or ".." in Path(path).parts:
        raise ValueError(f"{node}: invalid component cgroup path")
    inode = node_command(node, "stat", "-c", "%i", str(SCOPE) + path)
    return {"path": path, "id": int(inode)}


def system_components(node):
    components = {}
    for service in ("kubelet", "containerd"):
        path = node_command(node, "systemctl", "show", "-p", "ControlGroup", "--value", service + ".service")
        components[service] = cgroup(node, path)
    if node.endswith("-control-plane"):
        containers = json.loads(node_command(node, "crictl", "ps", "-o", "json"))["containers"]
        for name in ("kube-apiserver", "etcd"):
            container, = [value["id"] for value in containers if value["metadata"]["name"] == name]
            pid = int(json.loads(node_command(node, "crictl", "inspect", container))["info"]["pid"])
            group, = (line[3:] for line in node_command(node, "cat", f"/proc/{pid}/cgroup").splitlines()
                       if line.startswith("0::"))
            components[name] = cgroup(node, group)
    return components


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"runtimeguard-telemetry-[0-9]{8}", args.cluster):
        parser.error("requires a dedicated RuntimeGuard telemetry cluster")
    client = ("kubectl", "--kubeconfig", str(args.kubeconfig), "--context", "kind-" + args.cluster)
    expected = [f"{args.cluster}-{name}" for name in ("worker", "worker2", "control-plane")]
    inventory = {row["metadata"]["name"]: row for row in json.loads(run(*client, "get", "nodes", "-o", "json"))["items"]}
    if set(expected) != set(inventory):
        raise ValueError("The live kind inventory differs from the intended telemetry cluster")
    for node in inventory.values():
        if not any(row["type"] == "Ready" and row["status"] == "True" for row in node["status"]["conditions"]):
            raise ValueError("A local kind node is not ready")
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    boot = boot_path.read_text().strip()
    offsets = Path("/proc/self/timens_offsets").read_text().split()
    if any(int(offset) for offset in (offsets[1:3] + offsets[4:6])):
        raise ValueError("The local host has a nonzero monotonic or boottime namespace offset")
    for node in expected:
        local_offsets = node_command(node, "cat", "/proc/self/timens_offsets").split()
        if node_command(node, "cat", str(boot_path)) != boot or local_offsets != offsets:
            raise ValueError(f"{node}: kind and WSL do not share the expected monotonic clock")
    args.out.mkdir(parents=True, exist_ok=False)
    working_group, = (line[3:] for line in Path("/proc/self/cgroup").read_text().splitlines() if line.startswith("0::"))
    # The root cgroup is the WSL guest CPU accounting scope. Its cgroup memory
    # counters may be absent, so guest memory remains available from /proc.
    pilot_group = {"path": working_group, "id": (SCOPE / working_group.lstrip("/")).stat().st_ino}
    nodes = {
        role: {"name": name, "transport": "docker", "monotonic_offset_interval_ns": [0, 0],
               "components": system_components(name)}
        for role, name in zip(ROLES, expected)
    }
    nodes["pilot"] = {"name": socket.gethostname(), "transport": "local", "monotonic_offset_interval_ns": [0, 0],
                      "components": {"wsl-sampler-scope": pilot_group}}
    for name in expected:
        node_info = inventory[name]["status"]["nodeInfo"]
        nodes[next(role for role, node in nodes.items() if node["name"] == name)]["kernel"] = node_info["kernelVersion"]
    begin = time.monotonic_ns() + 3 * NS
    plan = {
        "run_id": args.cluster,
        "scope": "local kind instrumentation validation on one Linux kernel",
        "shared_kernel_boot_and_zero_time_namespace_offsets_verified": True,
        "measurement_begin_reference_ns": begin,
        "measurement_end_reference_ns": begin + 8 * NS,
        "nodes": nodes,
    }
    plan_path = args.out / "clock-plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n")
    journals = args.out / "journals"
    subprocess.run([sys.executable, HERE / "capture_node_resources.py", "--clock-plan", plan_path,
                    "--out", journals, "--timeout", "25"], check=True)
    report = args.out / "summary.json"
    subprocess.run([sys.executable, HERE / "replay_node_resources.py", "--clock-plan", plan_path,
                    "--journals", journals, "--out", report], check=True)
    results = json.loads(report.read_text())
    for role, stats in results["nodes"].items():
        if stats["samples"] < 8 or stats["cpu_active_seconds"] <= 0 or stats["min_observed_mem_available_bytes"] <= 0:
            raise ValueError(f"{role}: expected live guest counters and the eight-second window")
        for label, component in stats["components"].items():
            if component["cpu_usage_delta_usec"] is None or (
                role != "pilot" and component["max_observed_memory_current_bytes"] is None
            ):
                raise ValueError(f"{role}: missing required component counters for {label}")
    print(report)


if __name__ == "__main__":
    main()
