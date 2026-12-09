"""Verify Tetragon denial of direct reads from a synthetic file on each worker."""
import json
import time
import uuid

from bootstrap_pilot import KUBECTL, PILOT, WORKERS
from verify_file_policy import FIXTURE, TARGET, TOOLS

RELEASE = "runtimeguard-r1r2-tetragon"
SELECTOR = "app.kubernetes.io/instance=" + RELEASE
RUNTIMEGUARD = (
    ("agent", "runtime-guard-agent-system", "daemonset/runtime-guard-agent"),
    ("operator", "runtime-guard-operator-system", "deployment/runtime-guard-operator-controller-manager"),
)


def stop_runtimeguard(bootstrap):
    for label, namespace, resource in RUNTIMEGUARD:
        bootstrap.kubectl(f"stop-runtimeguard-{label}",
                         f"-n {namespace} delete {resource} --cascade=foreground --timeout=90s", timeout=100)
        pods = json.loads(bootstrap.kubectl(f"remaining-runtimeguard-{label}", f"-n {namespace} get pods -o json"))
        for pod in pods["items"]:
            metadata = pod["metadata"]
            if not metadata.get("deletionTimestamp"):
                raise RuntimeError(f"Unexpected active RuntimeGuard {label} Pod")
            bootstrap.kubectl(f"wait-runtimeguard-{label}-{metadata['name']}",
                             f"-n {namespace} wait pod/{metadata['name']} --for=delete --timeout=105s", timeout=115)
        pods = json.loads(bootstrap.kubectl(f"isolated-runtimeguard-{label}", f"-n {namespace} get pods -o json"))
        if pods["items"]:
            raise RuntimeError(f"RuntimeGuard {label} Pods still present")


def restore_runtimeguard(bootstrap, source):
    for label, _, _ in reversed(RUNTIMEGUARD):
        body = (source / f"runtimeguard-{label}-effective.json").read_bytes()
        bootstrap.kubectl(f"restore-runtimeguard-{label}", "apply -f -", body=body)


def verify_isolation(bootstrap):
    for worker in WORKERS:
        command = "sudo -n /usr/sbin/bpftool -j prog show"
        data = bootstrap.record(f"{worker}-comparator-isolation", bootstrap.ssh(worker, command, timeout=16))
        if any(p.get("name") in {"lsm_exec", "lsm_file_open", "lsm_connect"} for p in json.loads(data)):
            raise RuntimeError(f"Residual RuntimeGuard programs on {worker}")


def check_reads(bootstrap, namespace, agents):
    scope = f"-n {namespace}"
    policy = {
        "apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
        "metadata": {"name": "deny-fixture-read", "namespace": namespace},
        "spec": {"podSelector": {"matchLabels": {"runtimeguard-comparator": "file-fixture"}},
                 "lsmhooks": [{"hook": "file_open", "args": [{"index": 0, "type": "file"}],
                     "selectors": [{"matchArgs": [{"index": 0, "operator": "Equal", "values": [TARGET]}],
                                    "matchActions": [{"action": "Override", "argError": -1}]}]}]},
    }
    fixtures = {}
    probe = (TOOLS / "r1r2-lsm-probe").read_bytes()
    for index, worker in enumerate(WORKERS, start=1):
        name = f"comparator-file-{index}"
        pod = {"apiVersion": "v1", "kind": "Pod",
               "metadata": {"name": name, "namespace": namespace,
                            "labels": {"runtimeguard-comparator": "file-fixture"}},
               "spec": {"nodeName": worker, "restartPolicy": "Never", "automountServiceAccountToken": False,
                        "containers": [{"name": "fixture", "image": "busybox:1.36",
                                        "command": ["sh", "-c", f"printf '%s' \"$PILOT_FIXTURE\" > {TARGET} && exec sleep 360"],
                                        "env": [{"name": "PILOT_FIXTURE", "value": FIXTURE.decode()}],
                                        "volumeMounts": [{"name": "fixture", "mountPath": "/validation"}]}],
                        "volumes": [{"name": "fixture", "emptyDir": {}}]}}
        bootstrap.kubectl(f"{name}-create", "create -f -", body=json.dumps(pod).encode())
        bootstrap.kubectl(f"{name}-ready", f"{scope} wait --for=condition=Ready pod/{name} --timeout=90s", timeout=100)
        bootstrap.kubectl(f"{name}-identity", f"{scope} get pod {name} -o json")
        inside = f"{scope} exec {name} --"
        bootstrap.kubectl(f"{name}-install-probe", f"{scope} exec -i {name} -- sh -c 'cat >/tmp/lsm-probe && chmod 0755 /tmp/lsm-probe'", body=probe)
        direct = f"{inside} /tmp/lsm-probe --op=file --target={TARGET}"
        before = json.loads(bootstrap.kubectl(f"{name}-before", direct))
        positive = bootstrap.kubectl(f"{name}-positive-read", f"{inside} cat {TARGET}")
        if not before["success"] or positive.encode() != FIXTURE:
            raise RuntimeError(f"{worker}: positive read failed")
        fixtures[worker] = (name, inside, direct)

    body = json.dumps(policy, indent=2).encode()
    (bootstrap.out / "tetragon-file-policy.json").write_bytes(body + b"\n")
    bootstrap.kubectl("tetragon-policy-apply", "apply -f -", body=body)
    verified = {}
    for worker, (name, inside, direct) in fixtures.items():
        agent = agents[worker]
        command = f"-n kube-system exec {agent} -c tetragon -- tetra tracingpolicy list"
        deadline = time.monotonic() + 40
        for attempt in range(1, 21):
            output = bootstrap.kubectl(f"{name}-policy-list-{attempt:02}", command, timeout=15)
            rows = [line.lower().split() for line in output.splitlines() if "deny-fixture-read" in line]
            if any(namespace in row and "enabled" in row and "enforce" in row for row in rows):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{worker}: Tetragon policy was not enabled")
            time.sleep(2)
        else:
            raise RuntimeError(f"{worker}: Tetragon policy was not enabled")
        after = json.loads(bootstrap.kubectl(f"{name}-after", direct))
        cat = bootstrap.ssh(PILOT, f"{KUBECTL} {inside} cat {TARGET}", timeout=15)
        result = {"exit_code": cat.returncode, "stdout": cat.stdout.decode(), "stderr": cat.stderr.decode()}
        (bootstrap.out / f"{name}-independent-read.json").write_text(json.dumps(result, indent=2) + "\n")
        bootstrap.kubectl(f"{name}-policy-after", command + " -o json", timeout=15)
        verified[worker] = (not after["success"] and after["errno_is_eperm"] and not after["side_effect_observed"]
                            and cat.returncode != 0 and not cat.stdout and TARGET in result["stderr"]
                            and "Operation not permitted" in result["stderr"])
    return verified


def verify_tetragon(bootstrap, manifest, check=check_reads):
    verify_isolation(bootstrap)
    namespace = "runtimeguard-tetragon-file-" + uuid.uuid4().hex[:8]
    try:
        bootstrap.kubectl("tetragon-chart-apply", "apply --server-side -f -", body=manifest, timeout=100)
        bootstrap.kubectl("tetragon-operator-ready", f"-n kube-system rollout status deployment/{RELEASE}-operator "
                          "--timeout=155s", timeout=170)
        crd = "crd/tracingpoliciesnamespaced.cilium.io"
        deadline = time.monotonic() + 55
        for attempt in range(1, 21):
            output = bootstrap.kubectl(f"tetragon-crd-present-{attempt:02}",
                                      f"--request-timeout=8s get {crd} --ignore-not-found -o name", timeout=15)
            if output.strip():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("The Tetragon operator did not create its namespaced policy CRD")
            time.sleep(3)
        else:
            raise RuntimeError("The Tetragon operator did not create its namespaced policy CRD")
        bootstrap.kubectl("tetragon-crd-ready", f"wait --for=condition=Established {crd} --timeout=45s", timeout=55)
        for name in (RELEASE, RELEASE + "-rthooks"):
            bootstrap.kubectl(f"{name}-ready", f"-n kube-system rollout status daemonset/{name} --timeout=155s", timeout=170)
        pods = json.loads(bootstrap.kubectl("tetragon-pods", f"-n kube-system get pods -l {SELECTOR} -o json"))
        agents = {p["spec"]["nodeName"]: p["metadata"]["name"] for p in pods["items"]
                  if any(c["name"] == "tetragon" for c in p["spec"]["containers"])}
        if not set(WORKERS).issubset(agents):
            raise RuntimeError("Tetragon agents missing on one or both workers")
        bootstrap.kubectl("tetragon-file-namespace", f"create namespace {namespace}")
        return check(bootstrap, namespace, agents)
    finally:
        try:
            bootstrap.kubectl("tetragon-file-cleanup", f"delete namespace {namespace} --ignore-not-found --timeout=90s", timeout=100)
        finally:
            bootstrap.kubectl("tetragon-chart-cleanup", "delete --ignore-not-found --cascade=foreground --timeout=90s -f -",
                             body=manifest, timeout=100)
