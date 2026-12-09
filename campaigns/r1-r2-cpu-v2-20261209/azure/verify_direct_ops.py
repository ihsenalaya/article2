"""Short pilot for benign direct exec and TCP policy effects on campaign workers."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import time
import uuid

from bootstrap_pilot import CAMPAIGN, PILOT, WORKERS
from verify_file_policy import TOOLS

PILOT_IP = "10.44.1.30"
PORTS = {"allow": 32190, "deny": 32191}
EXEC = {kind: f"/tmp/pilot-exec-{kind}" for kind in PORTS}
MARKERS = {kind: f"/tmp/pilot-marker-{kind}" for kind in PORTS}
EXIT_CODES = {"allow": 0, "deny": 1}
POD_LABEL = "runtimeguard-pilot-direct"
POLICY = "direct-exec-and-tcp"


def on_pilot(bootstrap, label, command, *, body=None, timeout=15):
    return bootstrap.record(label, bootstrap.ssh(PILOT, command, body=body, timeout=timeout))


def start_listeners(bootstrap, scratch):
    on_pilot(bootstrap, "listener-directory", f"mkdir -m 700 {scratch}")
    script = CAMPAIGN / "scripts" / "record_tcp_effects.py"
    on_pilot(bootstrap, "listener-install", f"cat > {scratch}/listener.py", body=script.read_bytes())
    for kind, port in PORTS.items():
        state = f"{scratch}/{kind}"
        command = (f"nohup python3 {scratch}/listener.py --bind {PILOT_IP} --port {port} --duration 480 "
                   f"--out {state}.jsonl </dev/null >{state}.log 2>&1 & echo $! >{state}.pid")
        on_pilot(bootstrap, f"listener-{kind}-start", command)
        command = (f"for attempt in $(seq 1 20); do "
                   f'if test -s {state}.jsonl; then head -n 1 {state}.jsonl; exit; fi; '
                   f'sleep 1; done; cat {state}.log >&2; exit 1')
        row = json.loads(on_pilot(bootstrap, f"listener-{kind}-ready", command, timeout=25))
        if row["event"] != "listening" or row["local"] != [PILOT_IP, port]:
            raise RuntimeError(f"The independent {kind} listener has an unexpected binding")


def stop_listeners(bootstrap, scratch):
    for kind in PORTS:
        command = (f'if test -r {scratch}/{kind}.pid; then '
                   f'read -r pid < {scratch}/{kind}.pid; '
                   f'if grep -zFqx {scratch}/listener.py /proc/"$pid"/cmdline 2>/dev/null; '
                   'then kill "$pid" 2>/dev/null || true; fi; fi')
        on_pilot(bootstrap, f"listener-{kind}-stop", command)


def fixture(bootstrap, namespace, worker, index):
    name = f"direct-fixture-{index}"
    pod = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": name, "namespace": namespace, "labels": {POD_LABEL: "true"}},
           "spec": {"nodeName": worker, "restartPolicy": "Never", "automountServiceAccountToken": False,
                    "containers": [{"name": "fixture", "image": "busybox:1.36",
                                    "command": ["sleep", "420"]}]}}
    scope = f"-n {namespace}"
    bootstrap.kubectl(f"{name}-create", "create -f -", body=json.dumps(pod).encode())
    bootstrap.kubectl(f"{name}-ready", f"{scope} wait --for=condition=Ready pod/{name} --timeout=90s", timeout=100)
    identity = json.loads(bootstrap.kubectl(f"{name}-identity", f"{scope} get pod {name} -o json"))
    inside = f"{scope} exec -i {name} --"
    for label, target in {"runner": "/tmp/g1-runner", **EXEC}.items():
        body = (TOOLS / "r1r2-g1-runner").read_bytes() if label == "runner" else (
            f"#!/bin/sh\nset -e\nprintf '%s\\n' 'started-{label}' > {MARKERS[label]}\nexit {EXIT_CODES[label]}\n"
        ).encode()
        command = shlex.quote(f"cat > {target} && chmod 0755 {target}")
        bootstrap.kubectl(f"{name}-install-{label}", f"{inside} sh -c {command}", body=body)
    return name, identity["metadata"]["uid"]


def run_phase(bootstrap, namespace, name, phase):
    prefix = f"{name}-{phase}"
    inside = f"-n {namespace} exec {name} --"
    bootstrap.kubectl(f"{prefix}-reset-markers", f"{inside} rm -f {' '.join(MARKERS.values())}")
    tag = f"{namespace}-{prefix}"
    arguments = ["--bootstrap-wait=0s", "--reps-exec=1", "--reps-file=0", "--reps-network=1",
                 "--file-allow-target=/tmp/pilot-scratch", f"--observation-run-id={tag}"]
    for kind in PORTS:
        arguments.extend((f"--exec-{kind}-target={EXEC[kind]}", f"--network-{kind}-target={PILOT_IP}:{PORTS[kind]}"))
    attempts = json.loads(bootstrap.kubectl(f"{prefix}-attempts", f"{inside} /tmp/g1-runner {shlex.join(arguments)}",
                                           timeout=110))
    markers = {}
    for kind, path in MARKERS.items():
        command = shlex.quote(f"if test -f {path}; then cat {path}; fi")
        markers[kind] = bootstrap.kubectl(f"{prefix}-marker-{kind}", f"{inside} sh -c {command}")
    by_operation = {(row["op"], row["condition"]): row for row in attempts}
    if len(attempts) != 4 or set(by_operation) != {(op, kind) for op in ("exec", "network") for kind in PORTS}:
        raise RuntimeError(f"{prefix}: expected one attempt per operation and endpoint")
    expected_receipts = {}
    verification = {}
    for kind in PORTS:
        expected = phase == "before" or kind == "allow"
        execution = by_operation["exec", kind]
        connection = by_operation["network", kind]
        expected_receipts[kind] = {f"{tag}-{kind}-1"} if expected else set()
        marker = f"started-{kind}\n" if expected else ""
        exec_ok = (execution["target"] == EXEC[kind] and execution["execution_started"] == expected
                   and execution["success"] == expected and execution["errno_is_eperm"] != expected
                   and execution.get("exit_code") == (EXIT_CODES[kind] if expected else None)
                   and markers[kind] == marker)
        net_ok = (connection["target"] == f"{PILOT_IP}:{PORTS[kind]}" and connection["success"] == expected
                  and connection["errno_is_eperm"] != expected and not connection.get("observation_write_error"))
        verification[kind] = {"exec_expected_effect": exec_ok, "tcp_expected_return": net_ok}
    return verification, expected_receipts


def verify_listeners(bootstrap, scratch, expected):
    result = {}
    for kind, port in PORTS.items():
        label = f"listener-{kind}-final"
        rows = [json.loads(line) for line in on_pilot(bootstrap, label, f"cat {scratch}/{kind}.jsonl").splitlines()]
        accepted = [row for row in rows if row["event"] == "accepted"]
        received = [row["observation_id"] for row in rows if row["event"] == "marker_received"]
        live = rows[0]["event"] == "listening" and rows[0]["local"] == [PILOT_IP, port]
        verified = live and len(accepted) == len(received) == len(expected[kind]) and set(received) == expected[kind]
        result[kind] = {"verified": verified, "accepted": len(accepted), "markers": received,
                        "expected_markers": sorted(expected[kind])}
    return result


def exercise(bootstrap, namespace, apply_policy):
    scratch = f"/tmp/{namespace}"
    expected = {kind: set() for kind in PORTS}
    fixtures = {worker: fixture(bootstrap, namespace, worker, i) for i, worker in enumerate(WORKERS, 1)}
    try:
        start_listeners(bootstrap, scratch)
        checks = {}
        for phase in ("before", "after"):
            if phase == "after":
                apply_policy(fixtures)
            for worker, (name, uid) in fixtures.items():
                observed, receipts = run_phase(bootstrap, namespace, name, phase)
                checks.setdefault(worker, {"pod_uid": uid})[phase] = observed
                for kind in PORTS:
                    expected[kind].update(receipts[kind])
                if phase == "before" and not all(all(result.values()) for result in observed.values()):
                    raise RuntimeError(f"The positive direct-operation controls failed on {worker}")
        for kind in PORTS:
            on_pilot(bootstrap, f"listener-{kind}-live",
                     f'read -r pid < {scratch}/{kind}.pid; grep -zFqx {scratch}/listener.py /proc/"$pid"/cmdline')
        listeners = verify_listeners(bootstrap, scratch, expected)
        verified = (all(all(all(result.values()) for result in worker[phase].values())
                        for worker in checks.values() for phase in ("before", "after"))
                    and all(item["verified"] for item in listeners.values()))
        summary = {"formal": False, "verified": verified, "workers": checks, "listeners": listeners}
        (bootstrap.out / "direct-operations-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        stop_listeners(bootstrap, scratch)


def apply_signed_rules(bootstrap, namespace, fixtures, private_key):
    scope = f"-n {namespace}"
    for worker, (name, uid) in fixtures.items():
        command = [TOOLS / "r1r2-mint-test-decision", f"--name={name}", f"--namespace={namespace}",
                   f"--target-name={name}", f"--pod-uid={uid}", f"--node-identity={worker}",
                   "--exec-enforcement-mode=enforce", "--exec-default-action=allow",
                   f"--exec-denied-paths={EXEC['deny']}", "--file-default-action=allow",
                   "--network-default-action=deny", f"--network-allowed-cidrs={PILOT_IP}/32",
                   f"--network-allowed-ports={PORTS['allow']}"]
        decision = subprocess.check_output(command, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=private_key), timeout=12)
        bootstrap.create_signed_decision(f"{name}-signed", decision)
        bootstrap.kubectl(f"{name}-approve", f"{scope} patch aiplacementdecision {name} --subresource=status "
                          """--type merge -p '{"status":{"decision":"allow"}}'""")
        deadline = time.monotonic() + 40
        for attempt in range(1, 21):
            output = bootstrap.kubectl(f"{name}-policy-created-{attempt:02}",
                                       f"{scope} get runtimesecuritypolicy {name} --ignore-not-found -o name", timeout=14)
            if output.strip():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{worker}: no policy was derived within the deadline")
            time.sleep(2)
        else:
            raise RuntimeError(f"{worker}: no policy was derived within the deadline")
        bootstrap.kubectl(f"{name}-policy-ready", f"{scope} wait --for=condition=EnforcementReady "
                          f"runtimesecuritypolicy/{name} --timeout=90s", timeout=100)
        policy = json.loads(bootstrap.kubectl(f"{name}-policy", f"{scope} get runtimesecuritypolicy {name} -o json"))
        spec, status = policy["spec"], policy["status"]
        if (spec["binding"]["podUID"] != uid or spec["exec"].get("deniedPaths") != [EXEC["deny"]]
                or spec["networkEgress"].get("allowedPorts") != [PORTS["allow"]]
                or spec["networkEgress"].get("allowedCIDRs") != [f"{PILOT_IP}/32"]
                or spec["networkEgress"].get("defaultAction") != "deny" or status["appliedNodeName"] != worker
                or status["evidenceMode"] != "real" or status["verificationStatus"] != "Verified"
                or status["appliedPolicyGeneration"] != policy["metadata"]["generation"]
                or not status["appliedCgroupIDs"]):
            raise RuntimeError(f"{worker}: the verified rule or its workload binding differs")


def verify_runtimeguard_ops(bootstrap, signer_path):
    if signer_path.stat().st_mode & 0o077:
        raise RuntimeError("The scheduler signer must be private")
    signer = json.loads(signer_path.read_text())
    public = bootstrap.kubectl("direct-signer", "-n aiops-system get configmap attestation-scheduler-public-key "
                              "-o jsonpath='{.data.publicKeyHex}'").strip()
    if public != signer["PUBLIC_KEY_HEX"]:
        raise RuntimeError("The original scheduler signer differs from the trust anchor")
    namespace = "runtimeguard-direct-" + uuid.uuid4().hex[:8]
    bootstrap.kubectl("direct-file-namespace", f"create namespace {namespace}")
    try:
        return exercise(bootstrap, namespace,
                        lambda fixtures: apply_signed_rules(bootstrap, namespace, fixtures, signer["PRIVATE_KEY_HEX"]))
    finally:
        bootstrap.kubectl("direct-fixtures-cleanup", f"delete namespace {namespace} --timeout=90s", timeout=100)


def verify_tetragon_ops(bootstrap, namespace, agents):
    def apply_policy(_):
        exec_args = [{"index": 0, "operator": "Equal", "values": [EXEC["deny"]]}]
        net_args = [{"index": 1, "operator": "SAddr", "values": [f"{PILOT_IP}/32"]},
                    {"index": 1, "operator": "SPort", "values": [str(PORTS["deny"])]}]
        override = [{"action": "Override", "argError": -1}]
        policy = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
                  "metadata": {"name": POLICY, "namespace": namespace},
                  "spec": {"podSelector": {"matchLabels": {POD_LABEL: "true"}},
                           "lsmhooks": [
                               {"hook": "bprm_check_security", "args": [{"index": 0, "type": "linux_binprm"}],
                                "selectors": [{"matchArgs": exec_args, "matchActions": override}]},
                               {"hook": "socket_connect", "args": [{"index": 1, "type": "sockaddr"}],
                                "selectors": [{"matchArgs": net_args, "matchActions": override}]}]}}
        data = (json.dumps(policy, indent=2) + "\n").encode()
        (bootstrap.out / "direct-tetragon-policy.json").write_bytes(data)
        bootstrap.kubectl("direct-tetragon-policy-apply", "apply -f -", body=data)
        for worker in WORKERS:
            for attempt in range(1, 21):
                row = tetragon_policy(bootstrap, namespace, agents[worker], f"{worker}-direct-policy-{attempt:02}")
                if row and row["state"] == "TP_STATE_ENABLED" and row["mode"] == "TP_MODE_ENFORCE":
                    break
                if row and row["state"] in {"TP_STATE_LOAD_ERROR", "TP_STATE_ERROR", "TP_STATE_PARTIALLY_ENABLED"}:
                    raise RuntimeError(f"{worker}: Tetragon did not load both requested hooks")
                time.sleep(2)
            else:
                raise RuntimeError(f"{worker}: Tetragon policy was not ready")

    result = exercise(bootstrap, namespace, apply_policy)
    counters = {}
    for worker in WORKERS:
        row = tetragon_policy(bootstrap, namespace, agents[worker], f"{worker}-direct-policy-after")
        counters[worker] = int(row.get("stats", {}).get("action_counters", {}).get("override", 0))
    result["tetragon_overrides"] = counters
    result["verified"] = result["verified"] and all(n == 2 for n in counters.values())
    return result


def tetragon_policy(bootstrap, namespace, agent, label):
    command = f"-n kube-system exec {agent} -c tetragon -- tetra tracingpolicy list -o json"
    output = json.loads(bootstrap.kubectl(label, command, timeout=16))
    return next((row for row in output.get("policies", [])
                 if row["name"] == POLICY and row["namespace"] == namespace), None)
