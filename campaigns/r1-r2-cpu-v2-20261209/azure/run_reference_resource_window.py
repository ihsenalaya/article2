"""Measure the existing Azure reference load with aligned four-node counters."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import uuid

from bootstrap_pilot import CAMPAIGN, CONTROL, KUBECTL, PILOT, WORKERS
from pilot_session import HOSTS
from plan_resource_window import clock_plan
from run_reference_load import WORKER, listener, reconcile, verify_cached_image, workloads, write_json
from verify_tetragon import SELECTOR, verify_isolation

SCRIPTS = CAMPAIGN / "scripts"
sys.path.insert(0, str(SCRIPTS))
from replay_private_clocks import summarize  # noqa: E402

PORT = 38685
SERVICE = "runtimeguard-reference-listener-"


def observe_clocks(bootstrap, phase):
    source = (SCRIPTS / "probe_private_clocks.py").read_bytes()
    nonce = secrets.token_hex(8)
    addresses = {CONTROL: HOSTS["control-plane"], WORKERS[0]: HOSTS["worker-a"], WORKERS[1]: HOSTS["worker-b"]}

    def install(node):
        path = bootstrap.ssh(node, "mktemp -d /tmp/runtimeguard-resource-clock.XXXXXXXXXX", timeout=15)
        path.check_returncode()
        scratch = path.stdout.decode().strip()
        if not re.fullmatch(r"/tmp/runtimeguard-resource-clock\.[A-Za-z0-9]{10}", scratch):
            raise ValueError(f"{node}: unexpected clock scratch directory")
        bootstrap.ssh(node, f"cat > {scratch}/probe.py", body=source, timeout=15).check_returncode()
        return scratch

    pilot_dir = install(PILOT)
    prior = (bootstrap.out / "reference-start.json").is_file()

    def peer(node):
        address = addresses[node]
        scratch = install(node)
        command = shlex.join(["python3", f"{scratch}/probe.py", "--address", address, "--nonce", nonce, "--listen"])
        start = bootstrap.ssh(node, f"nohup {command} </dev/null >{scratch}/endpoint 2>{scratch}/stderr &", timeout=15)
        start.check_returncode()
        endpoint = bootstrap.ssh(node, f"test -s {scratch}/endpoint || sleep 1; cat {scratch}/endpoint", timeout=15)
        endpoint.check_returncode()
        port = json.loads(endpoint.stdout)["port"]
        command = shlex.join(["python3", f"{pilot_dir}/probe.py", "--address", address, "--nonce", nonce, "--port", str(port)])
        captures = bootstrap.ssh(PILOT, command, timeout=23)
        captures.check_returncode()
        return {"node": node, "workload_created_before_probes": prior,
                "workload_created_after_probes": (bootstrap.out / "reference-start.json").is_file(),
                "samples": [json.loads(line) for line in captures.stdout.splitlines()]}

    with ThreadPoolExecutor(max_workers=3) as pool:
        source_record = {"reference": PILOT, "observations": list(pool.map(peer, addresses))}
    write_json(bootstrap.out, f"resource-clock-{phase}-raw", source_record)
    result = summarize(source_record)
    write_json(bootstrap.out, f"resource-clock-{phase}-summary", result)
    return result


def control_plane_tasks(bootstrap):
    result = bootstrap.ssh(PILOT, f"{KUBECTL} get pods -n kube-system -o json", timeout=15)
    result.check_returncode()
    tasks = {}
    for pod in json.loads(result.stdout)["items"]:
        if pod["spec"]["nodeName"] != CONTROL:
            continue
        service = pod["metadata"].get("labels", {}).get("component")
        if service in {"etcd", "kube-apiserver", "kube-scheduler", "kube-controller-manager"}:
            container, = [c["containerID"].removeprefix("containerd://")
                          for c in pod["status"]["containerStatuses"] if c["name"] == service and c["ready"]]
            if not re.fullmatch(r"[a-f0-9]{64}", container):
                raise ValueError("Unexpected control-plane component container ID")
            tasks[service] = container
    if set(tasks) != {"etcd", "kube-apiserver", "kube-scheduler", "kube-controller-manager"}:
        raise RuntimeError("The live control plane lacks one or more measured static Pod components")
    return tasks


def cgroup_map(bootstrap, service):
    tasks = control_plane_tasks(bootstrap)
    workload = json.loads((bootstrap.out / "reference-workload-identities.json").read_text())
    nodes = {"active-worker": WORKER, "second-worker": WORKERS[1], "control-plane": CONTROL, "pilot": PILOT}

    def collect(role):
        node = nodes[role]
        unit_names = [service] if node == PILOT else ["kubelet", "containerd"]
        containers = tasks if node == CONTROL else {}
        command = shlex.join([*unit_names, "--", *(f"{name}={cid}" for name, cid in containers.items())])
        script = rb"""
set -eu
while [ "$1" != "--" ]; do
  unit=$1
  cg=$(systemctl show -p ControlGroup --value "$unit")
  case "$cg" in /*) ;; *) exit 2 ;; esac
  printf '%s\t%s\t%s\n' "$unit" "$cg" "$(stat -c '%i' "/sys/fs/cgroup$cg")"
  shift
done
shift
if [ "$#" -eq 0 ]; then exit 0; fi
tasks=$(sudo -n /usr/local/bin/ctr -n k8s.io tasks ls)
for pair in "$@"; do
  id=${pair#*=}
  label=${pair%=*}
  pid=$(printf '%s\n' "$tasks" | awk -v id="$id" '$1 == id {print $2}')
  case "$pid" in ''|*[!0-9]*) exit 3 ;; esac
  cg=$(sed -n 's/^0:://p' /proc/"$pid"/cgroup)
  case "$cg" in /*) ;; *) exit 4 ;; esac
  printf '%s\t%s\t%s\n' "$label" "$cg" "$(stat -c '%i' "/sys/fs/cgroup$cg")"
done
"""
        data = bootstrap.record(f"resource-components-{role}", bootstrap.ssh(node, "bash -s -- " + command,
                                                                            body=script, timeout=16))
        components = {}
        for line in data.splitlines():
            label, path, inode = line.split("\t")
            components[label] = {"path": path, "id": int(inode)}
        if set(components) != {*unit_names, *containers}:
            raise ValueError(f"{role}: incomplete component cgroup inventory")
        if role == "active-worker":
            for entry in workload.values():
                components[entry["name"]] = {"path": entry["cgroup"], "id": entry["cgroup_id"]}
        if role == "pilot":
            components["tcp-listener"] = components.pop(service)
        return components

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip(nodes, pool.map(collect, nodes)))


@contextmanager
def resource_capture(bootstrap, service, calibration):
    directory = bootstrap.out
    plan = clock_plan(json.loads((directory / "reference-workloads.json").read_text()), calibration,
                      cgroup_map(bootstrap, service))
    write_json(directory, "resource-clock-plan", plan)
    journals = directory / "node-journals"
    command = [sys.executable, SCRIPTS / "capture_node_resources.py", "--clock-plan", directory / "resource-clock-plan.json",
               "--ssh-config", bootstrap.config, "--out", journals, "--timeout", "365"]
    with (directory / "resource-capture.stderr").open("xb") as errors:
        handle = subprocess.Popen(command, stderr=errors)
        try:
            yield
        finally:
            try:
                status = handle.wait(timeout=25)
            except subprocess.TimeoutExpired:
                handle.terminate()
                status = handle.wait(timeout=12)
            (directory / "resource-capture-exit.txt").write_text(f"{status}\n")
    if status != 0:
        raise RuntimeError("The aligned four-node resource collector failed; retained partial journals")


def run_reference_resources(bootstrap, image):
    verify_isolation(bootstrap)
    tetra = json.loads(bootstrap.kubectl("reference-tetragon-isolation",
                       f"-n kube-system get pods,daemonsets -l {SELECTOR} -o json"))
    if tetra["items"]:
        raise RuntimeError("Tetragon resources remain active in the reference condition")
    verify_cached_image(bootstrap, image)
    write_json(bootstrap.out, "reference-image", image)
    calibration = observe_clocks(bootstrap, "before")
    suffix = uuid.uuid4().hex[:8]
    namespace = "runtimeguard-reference-" + suffix
    service = SERVICE + suffix
    bootstrap.kubectl("reference-namespace", f"create namespace {namespace}")
    try:
        with listener(bootstrap, PORT, service=service) as target:
            # Allocation, component inspection and sampler startup are outside
            # the measured workload windows.
            workloads(bootstrap, namespace, image, target, startup_seconds=80,
                      instrument=lambda _: resource_capture(bootstrap, service, calibration))
            observe_clocks(bootstrap, "after")
        result = reconcile(bootstrap.out)
        write_json(bootstrap.out, "reference-summary", result)
        if not result["valid"]:
            raise RuntimeError("The independent listener and client TCP counts differ")
        subprocess.run([sys.executable, SCRIPTS / "replay_node_resources.py", "--clock-plan",
                        bootstrap.out / "resource-clock-plan.json", "--journals", bootstrap.out / "node-journals",
                        "--out", bootstrap.out / "node-resources.json"], check=True, timeout=20)
        return result
    finally:
        bootstrap.kubectl("reference-cleanup", f"delete namespace {namespace} --timeout=70s", timeout=80)
