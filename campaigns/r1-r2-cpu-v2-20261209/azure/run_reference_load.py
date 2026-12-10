"""Measure the positive reference workload on a single campaign worker."""
from collections import Counter
from contextlib import contextmanager, nullcontext
import hashlib
import json
import re
import shlex
import subprocess
import time
import uuid

from bootstrap_pilot import CAMPAIGN, KUBECTL, PILOT, WORKERS
from pilot_session import HOSTS
from verify_tetragon import SELECTOR, verify_isolation

WORKER = WORKERS[0]
RATE = 9
STABILIZATION = 60
MEASUREMENT = 180
FILE = "/validation/expected.txt"
FIXTURE = "RuntimeGuard direct file validation\n"
NAMES = tuple(f"role-{role}-{i}" for role in ("a", "b") for i in range(1, 6))


def read_workload_bundle(directory):
    image = json.loads((directory / "workload-image-input.json").read_text())
    if not re.fullmatch(r"docker\.io/library/runtimeguard-r1r2-perf:pilot-[a-f0-9]{7,40}", image["image"]):
        raise ValueError("Expected the dedicated reference workload image tag")
    if any(not re.fullmatch(r"sha256:[a-f0-9]{64}", image[name]) for name in ("manifest", "config", "archive")):
        raise ValueError("Invalid reference workload image digest")
    checksum = hashlib.sha256()
    with (directory / "workload-image.tar").open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    if "sha256:" + checksum.hexdigest() != image["archive"]:
        raise ValueError("Workload archive checksum mismatch")
    return image


def write_json(out, name, value):
    (out / f"{name}.json").write_text(json.dumps(value, indent=2) + "\n")


def archive_image(bootstrap, directory, image):
    write_json(bootstrap.out, "reference-image", image)
    with (directory / "workload-image.tar").open("rb") as archive:
        result = subprocess.run(
            ["ssh", "-F", str(bootstrap.config), WORKER, "sudo -n /usr/local/bin/ctr -n k8s.io images import -"],
            stdin=archive, capture_output=True, timeout=160,
        )
    bootstrap.record("reference-image-import", result)
    verify_cached_image(bootstrap, image)


def verify_cached_image(bootstrap, image):
    query = "sudo -n /usr/local/bin/ctr -n k8s.io images ls " + shlex.quote(f"name=={image['image']}")
    refs = bootstrap.record("reference-image-inventory", bootstrap.ssh(WORKER, query, timeout=15)).splitlines()[1:]
    if len(refs) != 1 or refs[0].split()[0] != image["image"] or refs[0].split()[2] != image["manifest"]:
        raise RuntimeError("The live workload tag does not resolve to the recorded image manifest")


@contextmanager
def listener(bootstrap, port=0, *, service=None):
    ip = HOSTS["pilot"]
    remote = bootstrap.record("reference-listener-directory", bootstrap.ssh(
        PILOT, "mktemp -d /tmp/runtimeguard-reference.XXXXXXXXXX", timeout=12)).strip()
    if not re.fullmatch(r"/tmp/runtimeguard-reference\.[a-zA-Z0-9]{10}", remote):
        raise RuntimeError("Unexpected listener directory")
    script = f"{remote}/listener.py"
    journal = f"{remote}/listener.jsonl"
    bootstrap.record("reference-listener-upload", bootstrap.ssh(
        PILOT, f"cat > {script}", body=(CAMPAIGN / "scripts/record_tcp_effects.py").read_bytes(), timeout=12))
    listener_command = f"python3 {script} --bind {ip} --port {port} --duration 540 --out {journal}"
    if service is None:
        launch = f"nohup {listener_command} </dev/null >{remote}/stderr 2>&1 & echo $! >{remote}/pid"
    else:
        if not re.fullmatch(r"runtimeguard-reference-listener-[a-f0-9]{8}", service):
            raise ValueError("Unexpected listener service name")
        launch = (f"sudo -n systemd-run --unit={service} --uid=rgpilot --property=CPUAccounting=yes "
                  f"--property=MemoryAccounting=yes --property=RuntimeMaxSec=540 {listener_command}")
    bootstrap.record("reference-listener-start", bootstrap.ssh(PILOT, launch, timeout=16))
    try:
        for _ in range(12):
            result = bootstrap.ssh(PILOT, f"if test -s {journal}; then head -n 1 {journal}; fi", timeout=12)
            result.check_returncode()
            if result.stdout.strip():
                first = json.loads(result.stdout)
                if first["event"] != "listening" or first["local"][0] != ip:
                    raise RuntimeError("Listener was not bound to the private pilot address")
                yield f"{ip}:{first['local'][1]}"
                return
            time.sleep(1)
        raise RuntimeError("Reference listener did not become ready")
    finally:
        try:
            if service is None:
                stop = (f'read -r pid < {remote}/pid; if grep -zFqx {script} /proc/"$pid"/cmdline 2>/dev/null; '
                        'then kill -TERM "$pid"; fi')
            else:
                stop = f"sudo -n systemctl stop {service}"
            bootstrap.record("reference-listener-stop", bootstrap.ssh(PILOT, stop, timeout=18))
        finally:
            result = bootstrap.ssh(PILOT, f"cat {journal}", timeout=20)
            (bootstrap.out / "reference-listener.jsonl").write_bytes(result.stdout)
            result.check_returncode()


def pod(name, namespace, image, command, **spec):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": namespace, "labels": {"runtimeguard-reference": name}},
            "spec": {"nodeName": WORKER, "restartPolicy": "Never", "automountServiceAccountToken": False,
                     "terminationGracePeriodSeconds": 1,
                     "containers": [{"name": "workload", "image": image, "imagePullPolicy": "Never",
                                     "command": command, **spec}],
                     "volumes": [{"name": "fixture", "configMap": {"name": "fixture"}}]}}


def workload_pods(namespace, image, target, start):
    items = []
    for name in NAMES:
        items.append(pod(name, namespace, image, ["/perf-workload"],
                         args=["--op=mixed", "--mixed-cycle=exec,file,network", f"--file-target={FILE}",
                               f"--network-target={target}", f"--run-id={namespace}", f"--role={name}",
                               f"--offered-ops-per-second={RATE}", f"--stabilization={STABILIZATION}s",
                               f"--duration={MEASUREMENT}s", f"--start-monotonic-ns={start}", "--observe-effects"],
                         volumeMounts=[{"name": "fixture", "mountPath": "/validation", "readOnly": True}]))
    return {"apiVersion": "v1", "kind": "List", "items": items}


def capture_cgroups(bootstrap, scope, image):
    initial = json.loads(bootstrap.kubectl("reference-pods-start", f"{scope} get pods -o json"))["items"]
    identities = {}
    for item in initial:
        name, uid = (item["metadata"][key] for key in ("name", "uid"))
        status, = item["status"]["containerStatuses"]
        container_id = status["containerID"].removeprefix("containerd://")
        if (name not in NAMES or item["spec"]["nodeName"] != WORKER or not status["ready"]
                or not status["imageID"].endswith((image["manifest"], image["config"]))
                or not re.fullmatch(r"[a-f0-9]{64}", container_id)):
            raise RuntimeError("A live workload differed from its recorded assignment")
        identities[container_id] = {"name": name, "uid": uid, "worker": WORKER,
                                    "image_id": status["imageID"]}
    if len(identities) != len(NAMES):
        raise RuntimeError("The reference run did not start the ten assigned Pods")
    worker_script = rb"""set -euo pipefail
tasks=$(/usr/local/bin/ctr -n k8s.io tasks ls)
for id in "$@"; do
    pid=$(awk -v id="$id" '$1 == id {print $2}' <<<"$tasks")
    [[ $pid =~ ^[0-9]+$ ]]
    cg=$(sed -n 's/^0:://p' /proc/"$pid"/cgroup)
    [[ $cg == /* ]]
    printf '%s\t%s\t%s\n' "$id" "$cg" "$(stat -c '%i' "/sys/fs/cgroup$cg")"
done
"""
    raw = bootstrap.record("reference-worker-cgroups", bootstrap.ssh(
        WORKER, "sudo -n bash -s -- " + shlex.join(identities), body=worker_script, timeout=24))
    seen = set()
    for line in raw.splitlines():
        container_id, cgroup, inode = line.split("\t")
        entry = identities[container_id]
        if entry["uid"].replace("-", "_") not in cgroup and entry["uid"] not in cgroup:
            raise RuntimeError("A workload did not use the cgroup of its recorded Pod")
        entry.update(cgroup=cgroup, cgroup_id=int(inode))
        seen.add(container_id)
    if seen != set(identities) or len({entry["cgroup_id"] for entry in identities.values()}) != len(NAMES):
        raise RuntimeError("The recorded workloads lack separate cgroup identities")
    write_json(bootstrap.out, "reference-workload-identities", identities)


def workloads(bootstrap, namespace, image, target, *, prepare=None, instrument=None, startup_seconds=40,
              clock_check=None):
    scope = f"-n {namespace}"
    bootstrap.kubectl("reference-fixture", "apply -f -", body=json.dumps({
        "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "fixture", "namespace": namespace},
        "data": {"expected.txt": FIXTURE},
    }).encode())
    clock = pod("clock", namespace, image["image"], ["sleep", "180"])
    if clock_check:
        clock["spec"]["containers"][0]["volumeMounts"] = [
            {"name": "fixture", "mountPath": "/validation", "readOnly": True}
        ]
    bootstrap.kubectl("reference-clock", "create -f -", body=json.dumps(clock).encode())
    bootstrap.kubectl("reference-clock-ready", f"{scope} wait pod/clock --for=condition=Ready --timeout=45s", timeout=50)
    if clock_check:
        clock_check(bootstrap, scope)
    # This positive connection is recorded separately from all scheduled workload operations.
    positive = json.loads(bootstrap.kubectl("reference-network-positive", f"{scope} exec clock -- /perf-workload "
                                             f"--op=network --n=1 --network-target={target}", timeout=16))
    if positive["n_completed"] != 1 or positive["n_errors"] != 0:
        raise RuntimeError("The reference fixture cannot reach the private listener")
    now = int(bootstrap.kubectl("reference-worker-clock", f"{scope} exec clock -- "
                               "/perf-workload --print-monotonic-ns", timeout=15).strip())
    bootstrap.kubectl("reference-clock-delete", f"{scope} delete pod clock --timeout=20s", timeout=25)
    planned = now + startup_seconds * 1_000_000_000
    manifest = workload_pods(namespace, image["image"], target, planned)
    write_json(bootstrap.out, "reference-workloads", manifest)
    bootstrap.kubectl("reference-start", "create -f -", body=json.dumps(manifest).encode())
    names = " ".join(f"pod/{name}" for name in NAMES)
    try:
        bootstrap.kubectl("reference-ready", f"{scope} wait {names} --for=condition=Ready --timeout=28s", timeout=33)
        capture_cgroups(bootstrap, scope, image)
        sample_scope = instrument(planned) if instrument else nullcontext()
        with sample_scope:
            if prepare is not None:
                prepare(planned)
            wait_seconds = max(320, startup_seconds + STABILIZATION + MEASUREMENT + 12)
            bootstrap.kubectl("reference-complete", f"{scope} wait {names} "
                              f"--for=jsonpath='{{.status.phase}}'=Succeeded --timeout={wait_seconds}s",
                              timeout=wait_seconds + 5)
    finally:
        for name in NAMES:
            row = bootstrap.kubectl(f"reference-final-{name}", f"{scope} get pod {name} -o json", timeout=15)
            final = json.loads(row)
            result = bootstrap.ssh(PILOT, f"{KUBECTL} {scope} logs {name}",
                                   timeout=30)
            (bootstrap.out / f"reference-{name}.jsonl").write_bytes(result.stdout)
            write_json(bootstrap.out, f"reference-{name}-state", {
                "uid": final["metadata"]["uid"], "node": final["spec"]["nodeName"],
                "phase": final["status"]["phase"], "logs_exit": result.returncode,
            })


def reconcile(out, condition="reference"):
    manifest = json.loads((out / "reference-workloads.json").read_text())
    namespace = manifest["items"][0]["metadata"]["namespace"]
    identities = {entry["name"]: entry for entry in
                  json.loads((out / "reference-workload-identities.json").read_text()).values()}
    totals = {phase: {key: 0 for key in ("scheduled", "in_window", "successful", "not_started", "errors",
                                        "finished_after_window", "successful_tcp")}
              for phase in ("stabilization", "measurement")}
    starts = {phase: [] for phase in totals}
    fixture_digest = hashlib.sha256(FIXTURE.encode()).hexdigest()
    pods = {}
    for name in NAMES:
        state = json.loads((out / f"reference-{name}-state.json").read_text())
        if state != {"uid": identities[name]["uid"], "node": WORKER, "phase": "Succeeded", "logs_exit": 0}:
            raise ValueError(f"{name}: workload completion or identity could not be verified")
        rows = [json.loads(line) for line in (out / f"reference-{name}.jsonl").read_text().splitlines()]
        phases = {row["phase"]: row for row in rows if row["type"] == "phase"}
        if set(phases) != set(totals):
            raise ValueError(f"{name}: both scheduled phases must be present")
        for phase, duration in (("stabilization", STABILIZATION), ("measurement", MEASUREMENT)):
            row = phases[phase]
            counts = row["class_counts"]
            attempted = sum(value["attempted"] for value in counts.values())
            successful = sum(value["succeeded"] for value in counts.values())
            errors = sum(value["errors"] for value in counts.values())
            attempts = [item for item in rows if item["type"] == "attempt" and item["phase"] == phase]
            observed = Counter((item["class"], bool(item.get("error"))) for item in attempts)
            if (len(attempts) != attempted or len({(r["batch_index"], r["operation_index"]) for r in attempts}) != attempted
                    or any(r["run_id"] != namespace or r["role"] != name or r["end_monotonic_ns"] < r["start_monotonic_ns"]
                           for r in attempts)
                    or any(observed[key, True] != value["errors"] or observed[key, False] != value["succeeded"]
                           for key, value in counts.items())):
                raise ValueError(f"{name} {phase}: raw attempts and summary counters disagree")
            for attempt in attempts:
                if attempt.get("error"):
                    continue
                if ((attempt["class"] == "file" and attempt.get("read_sha256") != fixture_digest)
                        or (attempt["class"] == "exec" and attempt.get("exit_code") != 0)
                        or (attempt["class"] == "network" and not attempt.get("local_tcp"))):
                    raise ValueError(f"{name} {phase}: the reported effect differs from the fixture")
            if (row["run_id"] != namespace or row["role"] != name or row["planned_seconds"] != duration
                    or row["scheduled_ops"] != RATE * duration or row["configured_offered_ops_per_second"] != RATE
                    or row["class_cycle"] != ["exec", "file", "network"]
                    or attempted + row["not_started_ops"] != row["scheduled_ops"]
                    or attempted != successful + errors or row["cpu_total_seconds"] is None):
                raise ValueError(f"{name} {phase}: phase counters or workload settings differ")
            starts[phase].append(row["planned_start_monotonic_ns"])
            values = totals[phase]
            for key, value in (("scheduled", row["scheduled_ops"]), ("in_window", row["succeeded_in_window"]),
                               ("successful", successful), ("not_started", row["not_started_ops"]), ("errors", errors),
                               ("finished_after_window", row["finished_after_window"]),
                               ("successful_tcp", counts.get("network", {}).get("succeeded", 0))):
                values[key] += value
        pods[name] = dict(identities[name], measurement_cpu_seconds=phases["measurement"]["cpu_total_seconds"],
                          start_lag_ns=phases["measurement"]["started_monotonic_ns"] -
                                       phases["measurement"]["planned_start_monotonic_ns"])
    if any(len(set(times)) != 1 for times in starts.values()):
        raise ValueError("The workload Pods did not share one planned start on the worker")
    listen = [json.loads(line) for line in (out / "reference-listener.jsonl").read_text().splitlines()]
    accepted = sum(row["event"] == "accepted" for row in listen)
    expected_connections = 1 + sum(phase["successful_tcp"] for phase in totals.values())
    result = {"formal": False, "condition": condition, "run_id": namespace, "worker": WORKER,
              "offered_ops_per_pod_per_second": RATE, "pods": pods, "phases": totals,
              "listener_accepts_including_positive_check": accepted,
              "expected_accepts_including_positive_check": expected_connections,
              "valid": accepted == expected_connections,
              "candidate_sustained": accepted == expected_connections and all(
                  phase["in_window"] == phase["scheduled"] for phase in totals.values())}
    return result


def run_reference_load(bootstrap, directory, image):
    verify_isolation(bootstrap)
    tetragon = json.loads(bootstrap.kubectl("reference-tetragon-isolation",
                                          f"-n kube-system get pods,daemonsets -l {SELECTOR} -o json"))
    if tetragon["items"]:
        raise RuntimeError("Tetragon resources remain active in the reference condition")
    archive_image(bootstrap, directory, image)
    namespace = "runtimeguard-reference-" + uuid.uuid4().hex[:8]
    bootstrap.kubectl("reference-namespace", f"create namespace {namespace}")
    try:
        with listener(bootstrap) as target:
            workloads(bootstrap, namespace, image, target)
        result = reconcile(bootstrap.out)
        write_json(bootstrap.out, "reference-summary", result)
        if not result["valid"]:
            raise RuntimeError("The independent listener and client TCP counts differ")
        return result
    finally:
        bootstrap.kubectl("reference-cleanup", f"delete namespace {namespace} --timeout=70s", timeout=80)
