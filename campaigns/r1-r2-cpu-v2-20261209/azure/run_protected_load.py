"""Measure the same positive workload with the two isolated protection tools."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import os
import re
import shlex
import subprocess
import time
import uuid

from bootstrap_pilot import Bootstrap, CAMPAIGN
from run_reference_load import NAMES, WORKER, FILE, FIXTURE, archive_image, listener, reconcile, workloads, write_json
from transition_agent_image import replacement_agent
from verify_direct_ops import EXEC, PILOT_IP, PORTS, POLICY, tetragon_policy
from verify_file_policy import TARGET, TOOLS
from verify_recreation import wait_policy
from verify_tetragon import SELECTOR, restore_runtimeguard, verify_tetragon
from watch_permission_evidence import collect_permission_evidence

PORT = 38685


def policy_selector(action, args):
    return {"matchArgs": args, "matchActions": [{"action": action, **({"argError": -1} if action == "Override" else {})}]}


def equal(index, *values):
    return {"index": index, "operator": "Equal", "values": list(values)}


def network(port):
    return [{"index": 1, "operator": "SAddr", "values": [PILOT_IP + "/32"]},
            {"index": 1, "operator": "SPort", "values": [str(port)]}]


def configure_tetragon(bootstrap, namespace, agent, *, projected_file):
    def hook(name, arg, kind, allowed, denied):
        return {"hook": name, "args": [{"index": arg, "type": kind}],
                "selectors": [policy_selector("Override", denied), policy_selector("Post", allowed)]}

    file_match = ({"index": 0, "operator": "Postfix", "values": ["/" + os.path.basename(FILE)]}
                  if projected_file else equal(0, FILE))
    policy = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced",
              "metadata": {"name": POLICY, "namespace": namespace},
              "spec": {"podSelector": {"matchExpressions": [{"key": "runtimeguard-reference", "operator": "Exists"}]},
                       "lsmhooks": [
                           hook("bprm_check_security", 0, "linux_binprm",
                                [equal(0, "/bin/true", "/bin/busybox")], [equal(0, EXEC["deny"])]),
                           hook("file_open", 0, "file", [file_match], [equal(0, TARGET)]),
                           hook("socket_connect", 1, "sockaddr", network(PORT), network(PORTS["deny"])),
                       ]}}
    write_json(bootstrap.out, "comparison-tetragon-policy", policy)
    bootstrap.kubectl("comparison-tetragon-policy-apply", "apply -f -", body=json.dumps(policy).encode())
    for attempt in range(1, 21):
        row = tetragon_policy(bootstrap, namespace, agent, f"comparison-tetragon-policy-{attempt:02}")
        if row and row["state"] == "TP_STATE_ENABLED" and row["mode"] == "TP_MODE_ENFORCE":
            return
        if row and row["state"] in {"TP_STATE_LOAD_ERROR", "TP_STATE_ERROR", "TP_STATE_PARTIALLY_ENABLED"}:
            raise RuntimeError("The comparator could not load all three requested LSM hooks")
        time.sleep(2)
    raise RuntimeError("The comparator policy never became ready")


def collect_tetragon(bootstrap, namespace):
    script = rb"""import hashlib
import json
import os
from pathlib import Path
import sys
root=Path('/var/run/cilium/tetragon')
files=sorted(root.glob('tetragon*.log'),key=lambda path:(path.stat().st_mtime_ns,path.name))
if not files:
    raise SystemExit('No Tetragon event export files')
offset=0
for path in files:
    digest=hashlib.sha256()
    retained=0
    start=offset
    with path.open('rb') as source:
        info=os.fstat(source.fileno())
        for line in source:
            try:
                event=json.loads(line)
            except (json.JSONDecodeError,UnicodeDecodeError):
                print(json.dumps({'export_parse_error':path.name}),file=sys.stderr)
                continue
            for key in ('process_exec','process_exit','process_lsm'):
                if event.get(key,{}).get('process',{}).get('pod',{}).get('namespace')==sys.argv[1]:
                    sys.stdout.buffer.write(line)
                    digest.update(line)
                    retained+=1
                    offset+=len(line)
                    break
        size_after_read=os.fstat(source.fileno()).st_size
    print(json.dumps({'export_file':path.name,'bytes_before_read':info.st_size,'mtime_ns':info.st_mtime_ns,
                      'bytes_after_read':size_after_read,
                      'retained_offset_bytes':start,'retained_bytes':offset-start,
                      'retained_lines':retained,'retained_sha256':digest.hexdigest()}),file=sys.stderr)
"""
    result = bootstrap.ssh(WORKER, "sudo -n python3 - " + shlex.quote(namespace), body=script, timeout=70)
    (bootstrap.out / "comparison-tetragon-events.jsonl").write_bytes(result.stdout)
    export_files, errors = [], []
    for line in result.stderr.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            row = {}
        if "export_file" in row:
            export_files.append(row)
        else:
            errors.append(line)
    write_json(bootstrap.out, "comparison-tetragon-export-files", export_files)
    (bootstrap.out / "comparison-tetragon-events.stderr").write_bytes(b"".join(line + b"\n" for line in errors))
    result.check_returncode()
    offset = 0
    journal = memoryview(result.stdout)
    for row in export_files:
        end = offset + row["retained_bytes"]
        if (row["retained_offset_bytes"] != offset or end < offset or end > len(journal)
                or result.stdout.count(b"\n", offset, end) != row["retained_lines"]
                or hashlib.sha256(journal[offset:end]).hexdigest() != row["retained_sha256"]):
            raise RuntimeError(f"Tetragon export index disagrees with the saved bytes for {row['export_file']}")
        offset = end
    if not export_files or offset != len(journal):
        raise RuntimeError("The Tetragon export index does not cover the saved journal")


@contextmanager
def sample_workload_cgroups(bootstrap, planned):
    remote = bootstrap.record("comparison-sampler-directory", bootstrap.ssh(
        WORKER, "mktemp -d /tmp/runtimeguard-load-samples.XXXXXXXXXX", timeout=12)).strip()
    if not re.fullmatch(r"/tmp/runtimeguard-load-samples\.[a-zA-Z0-9]{10}", remote):
        raise RuntimeError("Unexpected workload sampler directory")
    for source in (CAMPAIGN / "scripts/sample_cgroup.py", CAMPAIGN / "scripts/sample_reference_cgroups.py",
                   bootstrap.out / "reference-workload-identities.json"):
        bootstrap.record(f"comparison-sampler-{source.stem}", bootstrap.ssh(
            WORKER, f"cat > {remote}/{source.name}", body=source.read_bytes(), timeout=12))
    deadline = planned + 240_000_000_000
    command = (f"sudo -n python3 {remote}/sample_reference_cgroups.py "
               f"--identities {remote}/reference-workload-identities.json --until-monotonic-ns {deadline}")
    with (bootstrap.out / "workload-cgroups.jsonl").open("xb") as data, (
        bootstrap.out / "workload-cgroups.stderr"
    ).open("xb") as errors:
        sampler = subprocess.Popen(["ssh", "-F", str(bootstrap.config), WORKER, command],
                                   stdout=data, stderr=errors)
        try:
            yield
        finally:
            try:
                status = sampler.wait(timeout=8)
            except subprocess.TimeoutExpired:
                sampler.terminate()
                status = sampler.wait(timeout=8)
            (bootstrap.out / "workload-cgroups-exit.txt").write_text(f"{status}\n")


def projected_file_check(bootstrap, scope):
    resolved = bootstrap.kubectl("comparison-file-resolved", f"{scope} exec clock -- readlink -f {FILE}",
                                timeout=15).strip()
    if not resolved.startswith("/validation/") or not resolved.endswith("/expected.txt"):
        raise RuntimeError("The ConfigMap fixture resolved outside the mounted fixture")
    output = bootstrap.kubectl("comparison-file-positive", f"{scope} exec clock -- cat {FILE}", timeout=15)
    if output != FIXTURE:
        raise RuntimeError("The read of the projected fixture did not return its recorded bytes")


def run_load(bootstrap, namespace, image, condition, *, prepare=None, clock_check=None):
    with listener(bootstrap, PORT) as target:
        workloads(bootstrap, namespace, image, target, prepare=prepare, startup_seconds=80 if prepare else 40,
                  instrument=lambda planned: sample_workload_cgroups(bootstrap, planned),
                  clock_check=clock_check)
    report = reconcile(bootstrap.out, condition)
    write_json(bootstrap.out, "reference-summary", report)
    if not report["valid"]:
        raise RuntimeError(f"The independent listener counts differ in {condition}")
    return report


def authorize(bootstrap, namespace, target_image, private_key):
    scope = f"-n {namespace}"
    identities = json.loads((bootstrap.out / "reference-workload-identities.json").read_text())

    def sign(entry):
        name = f"{namespace}-{entry['name']}"
        args = [TOOLS / "r1r2-mint-test-decision", f"--name={name}", f"--namespace={namespace}",
                f"--target-name={entry['name']}", f"--pod-uid={entry['uid']}", f"--node-identity={WORKER}",
                f"--image-digest={target_image['manifest']}", "--exec-enforcement-mode=enforce",
                "--exec-default-action=allow", f"--exec-denied-paths={EXEC['deny']}",
                "--file-default-action=allow", f"--file-denied-paths={TARGET}", "--network-default-action=deny",
                f"--network-allowed-cidrs={PILOT_IP}/32", f"--network-allowed-ports={PORT}"]
        decision = subprocess.check_output(args, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=private_key), timeout=12)
        bootstrap.create_signed_decision(f"{entry['name']}-signed", decision)
        bootstrap.kubectl(f"{entry['name']}-approve", f"{scope} patch aiplacementdecision {name} "
                          """--subresource=status --type merge -p '{"status":{"decision":"allow"}}'""")

        def applied(raw):
            policy = json.loads(raw)
            status = policy.get("status", {})
            if (policy["spec"]["binding"]["podUID"] == entry["uid"]
                    and status.get("appliedNodeName") == WORKER and status.get("evidenceMode") == "real"
                    and status.get("verificationStatus") == "Verified"
                    and status.get("appliedPolicyGeneration") == policy["metadata"]["generation"]
                    and entry["cgroup_id"] in set(map(int, status.get("appliedCgroupIDs", [])))):
                return policy
            return None

        return wait_policy(bootstrap, f"{entry['name']}-policy", f"{scope} get runtimesecuritypolicy {name} "
                           "--ignore-not-found -o json", applied, delay=1)

    with ThreadPoolExecutor(max_workers=5) as pool:
        policies = list(pool.map(sign, identities.values()))
    write_json(bootstrap.out, "comparison-runtimeguard-applied", policies)
    reading = bootstrap.kubectl("comparison-runtimeguard-ready-clock", f"{scope} exec {NAMES[0]} -- "
                                "/perf-workload --print-monotonic-ns", timeout=15)
    return int(reading.strip())


def tetragon_load(bootstrap, workload_image, tetragon, *, projected_file=False):
    tet = Bootstrap(bootstrap.config, bootstrap.out / "tetragon")

    def with_tetragon(active, namespace, agents):
        configure_tetragon(active, namespace, agents[WORKER], projected_file=projected_file)
        try:
            return run_load(active, namespace, workload_image, "tetragon",
                            clock_check=projected_file_check if projected_file else None)
        finally:
            collect_tetragon(active, namespace)

    return verify_tetragon(tet, tetragon, check=with_tetragon)


def protected_load(bootstrap, previous, workload_bundle, workload_image, tetragon, agent_bundle, image):
    archive_image(bootstrap, workload_bundle, workload_image)
    try:
        tet_result = tetragon_load(bootstrap, workload_image, tetragon)
    except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
        tet_result = {"formal": False, "valid": False, "error": str(error)}
        write_json(bootstrap.out / "tetragon", "comparison-tetragon-failure", tet_result)
    pods = json.loads(bootstrap.kubectl("comparison-remaining-tetragon",
                                        f"-n kube-system get pods -l {SELECTOR} -o json"))
    if pods["items"]:
        raise RuntimeError("Tetragon Pods remain after comparator cleanup")
    restore_runtimeguard(bootstrap, previous / "bootstrap")
    rg = Bootstrap(bootstrap.config, bootstrap.out / "runtimeguard")
    signer = previous / "bootstrap/scheduler-signing-key.json"
    if signer.stat().st_mode & 0o077:
        raise RuntimeError("The campaign signer must remain private")
    original = json.loads(signer.read_text())
    public = rg.kubectl("comparison-trust-anchor", "-n aiops-system get configmap attestation-scheduler-public-key "
                        "-o jsonpath='{.data.publicKeyHex}'").strip()
    if public != original["PUBLIC_KEY_HEX"]:
        raise RuntimeError("The campaign signer does not match the deployed trust anchor")
    with replacement_agent(rg, agent_bundle, image):
        rg.check_links()
        namespace = "runtimeguard-comparison-" + uuid.uuid4().hex[:8]
        rg.kubectl("comparison-namespace", f"create namespace {namespace}")
        try:
            with collect_permission_evidence(rg, namespace, "", duration_seconds=530):
                def before_window(start):
                    observed = authorize(rg, namespace, workload_image, original["PRIVATE_KEY_HEX"])
                    write_json(rg.out, "comparison-before-window", {"scheduled_ns": start, "verified_ns": observed})
                    if observed >= start:
                        raise RuntimeError("Some policies reached the worker after the shared start")

                rg_result = run_load(rg, namespace, workload_image, "runtimeguard", prepare=before_window)
        finally:
            rg.kubectl("comparison-runtimeguard-cleanup", f"delete namespace {namespace} --timeout=90s", timeout=100)
    return {"tetragon": tet_result, "runtimeguard": rg_result}
