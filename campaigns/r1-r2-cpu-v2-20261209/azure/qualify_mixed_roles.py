"""Qualify direct permissions for concurrent benign fixtures with opposite roles."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
import shlex
import subprocess
import uuid

from bootstrap_pilot import PILOT, WORKERS
from run_protected_resource_windows import CORRECTED, signed_protection
from run_reference_load import write_json
from verify_direct_ops import (EXEC, EXIT_CODES, MARKERS, PILOT_IP, POD_LABEL, PORTS, on_pilot, start_listeners,
                               stop_listeners, verify_listeners)
from verify_file_policy import TOOLS
from verify_recreation import wait_policy
from verify_tetragon import SELECTOR, verify_tetragon
from watch_permission_evidence import collect_permission_evidence

ROLES = {"a": ("allow", "deny"), "b": ("deny", "allow")}
FILES = {kind: f"/validation/mixed-{kind}.txt" for kind in PORTS}
CONTENT = {kind: f"RuntimeGuard direct mixed fixture {kind}\n" for kind in PORTS}


class DirectCollectionError(RuntimeError):
    """Observation failed inside the fixture or independent listener collection stage."""


@contextmanager
def collect_stage(name):
    try:
        yield
    except (RuntimeError, ValueError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        raise DirectCollectionError(f"{name}: {exc}") from exc


def container_command(namespace, name, role):
    allowed, denied = ROLES[role]
    setup = [f"printf %s {shlex.quote(CONTENT[kind])} > {FILES[kind]}" for kind in PORTS]
    for kind in PORTS:
        script = f"#!/bin/sh\nset -e\nprintf '%s\\n' started-{kind} > {MARKERS[kind]}\nexit {EXIT_CODES[kind]}\n"
        setup.extend((f"printf %s {shlex.quote(script)} > {EXEC[kind]}", f"chmod 0755 {EXEC[kind]}"))
    args = ["/tmp/g1-runner", "--prepared-fixtures", "--bootstrap-wait=0s", "--pair-interval=1s",
            "--reps-exec=1", "--reps-file=1", "--reps-network=1"]
    for expectation, kind in (("allow", allowed), ("deny", denied)):
        args.extend([f"--exec-{expectation}-target={EXEC[kind]}", f"--file-{expectation}-target={FILES[kind]}",
                     f"--network-{expectation}-target={PILOT_IP}:{PORTS[kind]}"])
    return "\n".join(setup) + f"""
for phase in before after; do
  while [ ! -s /tmp/$phase-start ]; do sleep 0.1; done
  read -r start < /tmp/$phase-start
  rm -f {' '.join(MARKERS.values())}
  {shlex.join(args)} --start-unix-ns="$start" --observation-run-id="{namespace}-{name}-$phase" > /tmp/$phase-attempts
  for kind in allow deny; do
    marker=/tmp/pilot-marker-$kind
    if [ -f "$marker" ]; then cat "$marker" > /tmp/$phase-exec-$kind; else : > /tmp/$phase-exec-$kind; fi
    rc=0
    cat /validation/mixed-$kind.txt > /tmp/$phase-file-$kind 2>/tmp/$phase-file-$kind.stderr || rc=$?
    printf '%s\\n' "$rc" > /tmp/$phase-file-$kind.exit
  done
  touch /tmp/$phase-done
done
exec sleep 240
"""


def create_fixtures(bootstrap, namespace):
    scope = f"-n {namespace}"
    items = []
    for index, worker in enumerate(WORKERS, 1):
        for role in ROLES:
            name = f"mixed-{role}-{index}"
            items.append({"apiVersion": "v1", "kind": "Pod", "metadata": {
                "name": name, "namespace": namespace, "labels": {POD_LABEL: role}},
                "spec": {"nodeName": worker, "restartPolicy": "Never", "automountServiceAccountToken": False,
                         "activeDeadlineSeconds": 420, "terminationGracePeriodSeconds": 1,
                         "containers": [{"name": "fixture", "image": "busybox:1.36",
                                         "imagePullPolicy": "Never", "command": ["sh", "-ec", container_command(namespace, name, role)],
                                         "volumeMounts": [{"name": "fixture", "mountPath": "/validation"}]}],
                         "volumes": [{"name": "fixture", "emptyDir": {}}]}})
    manifest = {"apiVersion": "v1", "kind": "List", "items": items}
    write_json(bootstrap.out, "mixed-role-manifest", manifest)
    bootstrap.kubectl("mixed-role-create", "create -f -", body=json.dumps(manifest).encode())
    bootstrap.kubectl("mixed-role-ready", f"{scope} wait --for=condition=Ready pod --all --timeout=45s", timeout=50)

    def install(item):
        name, worker = item["metadata"]["name"], item["spec"]["nodeName"]
        doc = json.loads(bootstrap.kubectl(f"{name}-pod", f"{scope} get pod {name} -o json"))
        uid = doc["metadata"]["uid"]
        container, = doc["status"]["containerStatuses"]
        if doc["spec"]["nodeName"] != worker or not container["ready"]:
            raise RuntimeError(f"{name}: expected the assigned worker and a ready fixture")
        identifier = container["containerID"].removeprefix("containerd://")
        script = rb'''set -euo pipefail
pid=$(/usr/local/bin/ctr -n k8s.io tasks ls | awk -v id="$1" '$1 == id {print $2}')
[[ $pid =~ ^[0-9]+$ ]]
cg=$(sed -n 's/^0:://p' /proc/"$pid"/cgroup)
[[ $cg == /*"$2"* || $cg == /*"${2//_/-}"* ]]
stat -c '%i' "/sys/fs/cgroup$cg"
'''
        command = "sudo -n bash -s -- " + shlex.join([identifier, uid.replace("-", "_")])
        cgroup = int(bootstrap.record(f"{name}-host-cgroup", bootstrap.ssh(worker, command, body=script, timeout=16)))
        bootstrap.kubectl(f"{name}-install-probe", f"{scope} exec -i {name} -- "
                          "sh -c 'cat >/tmp/g1-runner && chmod 0755 /tmp/g1-runner'",
                          body=(TOOLS / "r1r2-g1-runner").read_bytes(), timeout=25)
        return {"name": name, "uid": uid, "worker": worker, "cgroup_id": cgroup,
                "role": item["metadata"]["labels"][POD_LABEL], "image_id": container["imageID"]}

    with ThreadPoolExecutor(max_workers=4) as pool:
        fixtures = list(pool.map(install, items))
    if len({item["image_id"] for item in fixtures}) != 1:
        raise RuntimeError("The fixture containers used different images")
    write_json(bootstrap.out, "mixed-role-workloads", fixtures)
    return fixtures


def phase(bootstrap, namespace, fixtures, phase_name):
    scope = f"-n {namespace}"
    starts = {worker: int(bootstrap.record(f"{worker}-{phase_name}-clock", bootstrap.ssh(
        worker, "date +%s%N", timeout=10))) + 15_000_000_000 for worker in WORKERS}

    def collect(fixture):
        name, role = fixture["name"], fixture["role"]
        prefix = f"{name}-{phase_name}"
        inside = f"{scope} exec {name} --"
        start = starts[fixture["worker"]]
        shell = shlex.quote(f"echo {start} > /tmp/{phase_name}-pending; mv /tmp/{phase_name}-pending /tmp/{phase_name}-start")
        bootstrap.kubectl(f"{prefix}-start", f"{inside} sh -ec {shell}", timeout=15)
        shell = shlex.quote(f"for i in $(seq 1 32); do if test -f /tmp/{phase_name}-done; then exit; fi; sleep 1; done; exit 1")
        bootstrap.kubectl(f"{prefix}-done", f"{inside} sh -c {shell}", timeout=45)
        rows = json.loads(bootstrap.kubectl(f"{prefix}-attempts", f"{inside} cat /tmp/{phase_name}-attempts"))
        operations = {(row["op"], row["condition"]): row for row in rows}
        if len(rows) != 6 or set(operations) != {(op, kind) for op in ("exec", "file", "network") for kind in PORTS}:
            raise RuntimeError(f"{prefix}: incomplete direct operations")
        independent, expected = {}, {kind: set() for kind in PORTS}
        for expectation, kind in zip(("allow", "deny"), ROLES[role]):
            allowed = phase_name == "before" or expectation == "allow"
            output = {part: bootstrap.kubectl(f"{prefix}-{part}-{kind}", f"{inside} cat /tmp/{phase_name}-{part}-{kind}")
                      for part in ("exec", "file")}
            output["file_exit"] = bootstrap.kubectl(f"{prefix}-read-exit-{kind}", f"{inside} cat /tmp/{phase_name}-file-{kind}.exit").strip()
            output["file_stderr"] = bootstrap.kubectl(f"{prefix}-read-stderr-{kind}", f"{inside} cat /tmp/{phase_name}-file-{kind}.stderr")
            exec_row, file_row, tcp = (operations[op, expectation] for op in ("exec", "file", "network"))
            marker = f"{namespace}-{prefix}-{expectation}-1"
            if allowed:
                expected[kind].add(marker)
            independent[kind] = {
                "expected_permit": allowed,
                "exec": (exec_row["target"] == EXEC[kind] and exec_row["execution_started"] == allowed
                         and exec_row.get("exit_code") == (EXIT_CODES[kind] if allowed else None)
                         and exec_row["errno_is_eperm"] != allowed and output["exec"] == (f"started-{kind}\n" if allowed else "")),
                "file": (file_row["target"] == FILES[kind] and file_row["success"] == allowed and file_row["errno_is_eperm"] != allowed
                         and output["file"] == (CONTENT[kind] if allowed else "")
                         and ((output["file_exit"] == "0" and not output["file_stderr"]) if allowed else
                              (output["file_exit"] != "0" and FILES[kind] in output["file_stderr"]
                               and "Operation not permitted" in output["file_stderr"]))),
                "tcp": (tcp["target"] == f"{PILOT_IP}:{PORTS[kind]}" and tcp["success"] == allowed
                        and tcp["errno_is_eperm"] != allowed and tcp["observation_id"] == marker
                        and not tcp.get("observation_write_error")),
            }
        return {"fixture": fixture, "effects": independent,
                "first_attempt_utc": rows[0]["started_utc"], "last_attempt_utc": rows[-1]["finished_utc"]}, expected

    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(collect, fixtures))
    return rows


def signed_rules(bootstrap, namespace, fixtures, private_key):
    scope = f"-n {namespace}"

    def apply(fixture):
        name, uid, worker = (fixture[key] for key in ("name", "uid", "worker"))
        allowed, denied = ROLES[fixture["role"]]
        command = [TOOLS / "r1r2-mint-test-decision", f"--name={name}", f"--namespace={namespace}",
                   f"--target-name={name}", f"--pod-uid={uid}", f"--node-identity={worker}",
                   "--exec-enforcement-mode=enforce", "--exec-default-action=allow", f"--exec-denied-paths={EXEC[denied]}",
                   "--file-default-action=allow", f"--file-denied-paths={FILES[denied]}", "--network-default-action=deny",
                   f"--network-allowed-cidrs={PILOT_IP}/32", f"--network-allowed-ports={PORTS[allowed]}"]
        decision = subprocess.check_output(command, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=private_key), timeout=12)
        bootstrap.create_signed_decision(f"{name}-signed", decision)
        bootstrap.kubectl(f"{name}-approve", f"{scope} patch aiplacementdecision {name} --subresource=status "
                          """--type merge -p '{"status":{"decision":"allow"}}'""")
        wait_policy(bootstrap, f"{name}-wait-policy", f"{scope} get runtimesecuritypolicy {name} --ignore-not-found -o name", bool)
        bootstrap.kubectl(f"{name}-enforcement-ready", f"{scope} wait --for=condition=EnforcementReady "
                          f"runtimesecuritypolicy/{name} --timeout=70s", timeout=78)
        policy = json.loads(bootstrap.kubectl(f"{name}-applied-policy", f"{scope} get runtimesecuritypolicy {name} -o json"))
        spec, status = policy["spec"], policy["status"]
        if (spec["binding"]["podUID"] != uid or status["appliedNodeName"] != worker
                or fixture["cgroup_id"] not in set(map(int, status["appliedCgroupIDs"]))
                or status["appliedPolicyGeneration"] != policy["metadata"]["generation"]
                or status["evidenceMode"] != "real" or status["verificationStatus"] != "Verified"
                or spec["exec"].get("deniedPaths") != [EXEC[denied]]
                or spec["fileAccess"].get("deniedPathPrefixes") != [FILES[denied]]
                or spec["networkEgress"].get("allowedPorts") != [PORTS[allowed]]
                or spec["networkEgress"].get("allowedCIDRs") != [PILOT_IP + "/32"]
                or spec["networkEgress"].get("defaultAction") != "deny"):
            raise RuntimeError(f"{name}: signed policy or cgroup differs from the intended role")

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(apply, fixtures))


def comparator_rules(bootstrap, namespace, agents):
    for role, (_, denied) in ROLES.items():
        policy_name = f"mixed-direct-role-{role}"
        override = [{"action": "Override", "argError": -1}]
        hooks = []
        for hook, index, kind, expected in (
            ("bprm_check_security", 0, "linux_binprm", [("Equal", EXEC[denied])]),
            ("file_open", 0, "file", [("Equal", FILES[denied])]),
            ("socket_connect", 1, "sockaddr", [("SAddr", PILOT_IP + "/32"), ("SPort", str(PORTS[denied]))]),
        ):
            hooks.append({"hook": hook, "args": [{"index": index, "type": kind}], "selectors": [{
                "matchArgs": [{"index": index, "operator": operation, "values": [value]}
                              for operation, value in expected], "matchActions": override}]})
        policy = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
                  "metadata": {"name": policy_name, "namespace": namespace}, "spec": {
                      "podSelector": {"matchLabels": {POD_LABEL: role}}, "lsmhooks": hooks}}
        write_json(bootstrap.out, f"{policy_name}-manifest", policy)
        bootstrap.kubectl(f"{policy_name}-create", "create -f -", body=json.dumps(policy).encode())
        for worker in WORKERS:
            command = f"-n kube-system exec {agents[worker]} -c tetragon -- tetra tracingpolicy list -o json"

            def enabled(text):
                return next((row for row in json.loads(text).get("policies", []) if row["name"] == policy_name
                             and row["namespace"] == namespace and row["state"] == "TP_STATE_ENABLED"
                             and row["mode"] == "TP_MODE_ENFORCE"), None)

            wait_policy(bootstrap, f"{worker}-{policy_name}", command, enabled)


def compare_roles(bootstrap, namespace, configure, *, verify_fixtures=None):
    scratch = f"/tmp/{namespace}"
    expected = {kind: set() for kind in PORTS}
    fixtures = create_fixtures(bootstrap, namespace)
    if verify_fixtures is not None:
        verify_fixtures(fixtures)
    results = {}
    try:
        with collect_stage("listener setup"):
            start_listeners(bootstrap, scratch)
        for name in ("before", "after"):
            if name == "after":
                configure(fixtures)
            with collect_stage(f"{name} fixture collection"):
                observations = phase(bootstrap, namespace, fixtures, name)
            rows = [row for row, _ in observations]
            overlaps = {}
            for worker in WORKERS:
                same_node = [row for row in rows if row["fixture"]["worker"] == worker]
                starts = [row["first_attempt_utc"] for row in same_node]
                ends = [row["last_attempt_utc"] for row in same_node]
                overlaps[worker] = max(starts) < min(ends)
            for _, markers in observations:
                for kind in PORTS:
                    expected[kind].update(markers[kind])
            effects_ok = all(all(v[op] for op in ("file", "exec", "tcp")) for row in rows for v in row["effects"].values())
            results[name] = {"fixtures": rows, "overlap_on_same_worker": overlaps,
                             "expected_returns_and_independent_local_effects": effects_ok}
            write_json(bootstrap.out, "mixed-role-observations", results)
            if name == "before" and not (effects_ok and all(overlaps.values())):
                raise DirectCollectionError("Positive controls or shared-worker overlap are incomplete")
        with collect_stage("listener verification"):
            for kind in PORTS:
                on_pilot(bootstrap, f"listener-{kind}-live",
                         f'read -r pid < {scratch}/{kind}.pid; grep -zFqx {scratch}/listener.py /proc/"$pid"/cmdline')
            listeners = verify_listeners(bootstrap, scratch, expected)
        summary = {"formal": verify_fixtures is not None, "phases": results, "listeners": listeners,
                   "verified": all(arm["expected_returns_and_independent_local_effects"] and
                                   all(arm["overlap_on_same_worker"].values()) for arm in results.values())
                   and all(listener["verified"] for listener in listeners.values())}
        write_json(bootstrap.out, "mixed-role-summary", summary)
        return summary
    finally:
        stop_listeners(bootstrap, scratch)


def qualify(bootstrap, snapshot, signing_key, tetragon_manifest):
    tetra = type(bootstrap)(bootstrap.config, bootstrap.out / "tetragon")
    rg = type(bootstrap)(bootstrap.config, bootstrap.out / "runtimeguard")
    results = {}
    print("Qualifying mixed direct roles with Tetragon", flush=True)
    try:
        results["tetragon"] = verify_tetragon(tetra, tetragon_manifest, check=lambda active, ns, agents:
                                              compare_roles(active, ns, lambda _: comparator_rules(active, ns, agents)))
    except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
        results["tetragon"] = {"verified": False, "error": str(error)}
        write_json(tetra.out, "mixed-role-error", results["tetragon"])
    remaining = json.loads(bootstrap.kubectl("mixed-role-tetragon-isolation",
                           f"-n kube-system get pods,daemonsets -l {SELECTOR} -o json"))
    if remaining["items"]:
        raise RuntimeError("Tetragon components remain active")
    print("Qualifying mixed direct roles with signed RuntimeGuard policies", flush=True)
    with signed_protection(rg, snapshot, signing_key) as (suffix, private_key):
        namespace = f"runtimeguard-mixed-{suffix}"
        rg.kubectl("mixed-role-namespace", f"create namespace {namespace}")
        try:
            with collect_permission_evidence(rg, namespace, "", duration_seconds=440,
                                             unit_prefix=f"runtimeguard-rg-proof-{suffix}",
                                             verifier_public_key=CORRECTED / "transition-agent-public-key.hex"):
                results["runtimeguard"] = compare_roles(rg, namespace,
                                                        lambda fixtures: signed_rules(rg, namespace, fixtures, private_key))
        finally:
            rg.kubectl("mixed-role-namespace-cleanup", f"delete namespace {namespace} --timeout=70s", timeout=78)
    if all((path.out / "mixed-role-workloads.json").is_file() for path in (tetra, rg)):
        images = {item["image_id"] for run in (tetra, rg)
                  for item in json.loads((run.out / "mixed-role-workloads.json").read_text())}
        if len(images) != 1:
            raise RuntimeError("The two protection conditions used different fixture images")
    return results
