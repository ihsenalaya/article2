"""Measure the two already-qualified protection conditions with the reference instrumentation."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import uuid

from bootstrap_pilot import Bootstrap, KUBECTL, PILOT, WORKERS
from run_protected_load import authorize, collect_tetragon, configure_tetragon, projected_file_check
from run_reference_load import WORKER, listener, reconcile, verify_cached_image, workloads, write_json
from run_reference_resource_window import PORT, SCRIPTS, SERVICE, observe_clocks, resource_capture
from verify_file_policy import TOOLS
from verify_tetragon import RUNTIMEGUARD, SELECTOR, verify_tetragon
from watch_permission_evidence import collect_permission_evidence

HERE = Path(__file__).resolve().parent
RECORDS = HERE / "qualification-20261209"
CORRECTED = RECORDS / "corrected-permission-transition-20261209T1922Z"
TETRAGON = RECORDS / "tetragon-load-retry-20261209T2127Z/tetragon-rendered.yaml.gz"


def run_aligned(bootstrap, namespace, image, condition, *, prepare=None, clock_check=None, pilot_units=()):
    calibration = observe_clocks(bootstrap, "before")
    service = SERVICE + uuid.uuid4().hex[:8]
    directory = bootstrap.out
    with listener(bootstrap, PORT, service=service) as target:
        workloads(bootstrap, namespace, image, target, startup_seconds=80, prepare=prepare, clock_check=clock_check,
                  instrument=lambda _: resource_capture(bootstrap, service, calibration, condition=condition,
                                                        pilot_units=pilot_units))
        observe_clocks(bootstrap, "after")
    result = reconcile(directory, condition)
    write_json(directory, "reference-summary", result)
    if not result["valid"]:
        raise RuntimeError(f"{condition}: the independent listener and client TCP counts differ")
    subprocess.run([sys.executable, SCRIPTS / "replay_node_resources.py", "--clock-plan",
                    directory / "resource-clock-plan.json", "--journals", directory / "node-journals",
                    "--out", directory / "node-resources.json"], check=True, timeout=20)
    return result


def cache_digest(bootstrap, worker, image):
    tag_filter = shlex.quote(f"name=={image['image']}")
    refs = bootstrap.record(f"transition-image-inventory-{worker}", bootstrap.ssh(
        worker, f"sudo -n /usr/local/bin/ctr -n k8s.io images ls {tag_filter}", timeout=15)).splitlines()[1:]
    if len(refs) != 1 or refs[0].split()[0] != image["image"] or refs[0].split()[2] != image["manifest"]:
        raise RuntimeError(f"{worker}: cached corrected agent manifest differs from the preceding pilot")


def signed_documents(source, image, anchor, pin):
    image_digest = image["image"].rsplit(":", 1)[0] + "@" + image["manifest"]
    for label, namespace, resource in reversed(RUNTIMEGUARD):
        doc = json.loads((source / f"{label}.json").read_text())
        name = "agent" if label == "agent" else "manager"
        container, = [c for c in doc["spec"]["template"]["spec"]["containers"] if c["name"] == name]
        update = {"AGENT_IMAGE_DIGEST": image_digest, "TRUST_ANCHOR_CONFIGMAP_NAME": anchor}
        if label == "agent":
            container["image"], container["imagePullPolicy"] = image["image"], "Never"
            update["TRUST_ANCHOR_PIN_PATH"] = pin
        environment = container.setdefault("env", [])
        environment[:] = [entry for entry in environment if entry["name"] not in update]
        environment.extend({"name": name, "value": value} for name, value in update.items())
        yield label, namespace, resource, doc


@contextmanager
def signed_protection(bootstrap, snapshot, signing_key):
    image = json.loads((CORRECTED / "agent-image-input.json").read_text())
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda worker: cache_digest(bootstrap, worker, image), WORKERS))
    write_json(bootstrap.out, "transition-image-input", image)
    if signing_key.stat().st_mode & 0o077:
        raise ValueError("The pilot scheduler signing key must be restricted")
    key = json.loads(signing_key.read_text())
    if not re.fullmatch(r"[a-f0-9]{64}", key["PUBLIC_KEY_HEX"]):
        raise ValueError("The scheduler public key must have the Ed25519 hex representation")
    suffix = uuid.uuid4().hex[:8]
    anchor = "runtimeguard-pilot-signing-" + suffix
    original_name = "attestation-scheduler-public-key"
    pin = f"/var/lib/runtime-guard-agent/{anchor}.pin"
    original_pin = "/var/lib/runtime-guard-agent/trust-anchor.pin"
    original_anchor = bootstrap.kubectl("original-trust-anchor", f"-n aiops-system get configmap {original_name} "
                                         "-o jsonpath='{.data.publicKeyHex}'").strip()

    def pin_state(worker):
        # The original pin is public key material. Retain its fingerprint.
        result = bootstrap.ssh(worker, f"if sudo -n test -f {original_pin}; then sudo -n sha256sum {original_pin}; "
                               "else printf absent; fi", timeout=12)
        result.check_returncode()
        return result.stdout.decode().strip()

    original_pins = {worker: pin_state(worker) for worker in WORKERS}
    configmap = {"apiVersion": "v1", "kind": "ConfigMap",
                 "metadata": {"name": anchor, "namespace": "aiops-system"}, "immutable": True,
                 "data": {"publicKeyHex": key["PUBLIC_KEY_HEX"]}}
    write_json(bootstrap.out, "comparison-campaign-trust-profile",
               {"name": anchor, "pin_path": pin, "public_key_hex": key["PUBLIC_KEY_HEX"],
                "original_anchor_public_key_hex": original_anchor, "original_node_pin_checksums": original_pins})
    bootstrap.kubectl("comparison-campaign-trust-create", "create -f -", body=json.dumps(configmap).encode())
    components = []
    try:
        for label, namespace, resource, document in signed_documents(snapshot, image, anchor, pin):
            components.append((label, namespace, resource))
            bootstrap.kubectl(f"comparison-start-{label}", "create -f -", body=json.dumps(document).encode())
        for label, namespace, resource in components:
            bootstrap.kubectl(f"comparison-ready-{label}", f"-n {namespace} rollout status "
                              f"{resource} --timeout=150s", timeout=165)
        pod_result = bootstrap.ssh(PILOT, f"{KUBECTL} get pods -n runtime-guard-agent-system "
                                   "-l app=runtime-guard-agent -o json", timeout=15)
        pod_result.check_returncode()
        pods = [{"node": p["spec"]["nodeName"], "image_id": c["imageID"], "ready": c["ready"]}
                for p in json.loads(pod_result.stdout)["items"] for c in p["status"]["containerStatuses"] if c["name"] == "agent"]
        write_json(bootstrap.out, "transition-image-running", pods)
        if ({p["node"] for p in pods} != set(WORKERS) or len(pods) != len(WORKERS)
                or any(not p["ready"] or not p["image_id"].endswith((image["config"], image["manifest"])) for p in pods)):
            raise RuntimeError("The worker agent Pods did not use the verified corrected image")
        bootstrap.check_links()
        yield suffix, key["PRIVATE_KEY_HEX"]
    finally:
        try:
            for label, namespace, resource in reversed(components):
                bootstrap.kubectl(f"comparison-stop-{label}", f"-n {namespace} delete {resource} "
                                  "--cascade=foreground --ignore-not-found --timeout=90s", timeout=100)
        finally:
            bootstrap.kubectl("comparison-campaign-trust-delete", f"-n aiops-system delete configmap {anchor} "
                              "--ignore-not-found --timeout=20s", timeout=25)
        anchor_restored = bootstrap.kubectl("original-trust-anchor-final", f"-n aiops-system get configmap {original_name} "
                                            "-o jsonpath='{.data.publicKeyHex}'").strip()
        verified = anchor_restored == original_anchor and all(pin_state(worker) == original_pins[worker] for worker in WORKERS)
        write_json(bootstrap.out, "comparison-original-trust-retained", {"verified": verified})
        if not verified:
            raise RuntimeError("The original trust configuration changed during the scoped pilot")
        for worker in WORKERS:
            quoted = shlex.quote(pin)
            expected = shlex.quote(key["PUBLIC_KEY_HEX"])
            bootstrap.record(f"{worker}-comparison-pin-cleanup", bootstrap.ssh(
                worker, f"if sudo -n test -f {quoted}; then test \"$(sudo -n cat {quoted})\" = {expected} "
                        f"&& sudo -n rm -- {quoted}; fi", timeout=15))


def run_runtimeguard_resources(bootstrap, snapshot, signing_key, workload_image):
    with signed_protection(bootstrap, snapshot, signing_key) as (suffix, private_key):
        namespace = f"runtimeguard-comparison-{suffix}"
        units = f"runtimeguard-rg-proof-{suffix}"
        bootstrap.kubectl("comparison-namespace", f"create namespace {namespace}")
        try:
            public_key = CORRECTED / "transition-agent-public-key.hex"
            with collect_permission_evidence(bootstrap, namespace, "", duration_seconds=530, unit_prefix=units,
                                             verifier_public_key=public_key):
                def before_window(start):
                    observed = authorize(bootstrap, namespace, workload_image, private_key)
                    write_json(bootstrap.out, "comparison-before-window", {"scheduled_ns": start, "verified_ns": observed})
                    if observed >= start:
                        raise RuntimeError("The policies did not reach the worker before the common start")
                return run_aligned(bootstrap, namespace, workload_image, "runtimeguard", prepare=before_window,
                                   pilot_units=tuple(f"{units}-{service}" for service in ("policy", "evidence", "verifier")))
        finally:
            bootstrap.kubectl("comparison-runtimeguard-cleanup", f"delete namespace {namespace} --timeout=85s", timeout=95)


def run_protected_resources(bootstrap, snapshot, signing_key, workload_image, tetragon_manifest):
    verify_cached_image(bootstrap, workload_image)
    write_json(bootstrap.out, "reference-image", workload_image)
    tetragon = Bootstrap(bootstrap.config, bootstrap.out / "tetragon")

    def with_tetragon(active, namespace, agents):
        configure_tetragon(active, namespace, agents[WORKER], projected_file=True)
        try:
            return run_aligned(active, namespace, workload_image, "tetragon", clock_check=projected_file_check)
        finally:
            collect_tetragon(active, namespace)

    results = {}
    try:
        print("Starting the pinned Tetragon condition and resource collectors", flush=True)
        results["tetragon"] = verify_tetragon(tetragon, tetragon_manifest, check=with_tetragon)
    except (RuntimeError, ValueError, subprocess.SubprocessError) as error:
        write_json(tetragon.out, "comparison-tetragon-failure", {"valid": False, "error": str(error)})
        results["tetragon"] = {"valid": False, "error": str(error)}
    remaining = json.loads(bootstrap.kubectl("comparison-remaining-tetragon",
                           f"-n kube-system get pods,daemonsets -l {SELECTOR} -o json"))
    if remaining["items"]:
        raise RuntimeError("Tetragon resources remain active before the RuntimeGuard condition")
    print("Starting RuntimeGuard with its scoped scheduler signing profile", flush=True)
    runtimeguard = Bootstrap(bootstrap.config, bootstrap.out / "runtimeguard")
    results["runtimeguard"] = run_runtimeguard_resources(runtimeguard, snapshot, signing_key, workload_image)
    return results
