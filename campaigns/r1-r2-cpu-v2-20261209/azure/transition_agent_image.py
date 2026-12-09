"""Install a verified local RuntimeGuard pilot image on the two campaign workers."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import re
import shlex
import subprocess

from bootstrap_pilot import KUBECTL, PILOT, WORKERS

AGENT = ("runtime-guard-agent-system", "daemonset/runtime-guard-agent", "agent")
OPERATOR = ("runtime-guard-operator-system",
            "deployment/runtime-guard-operator-controller-manager", "manager")
DIGEST_KEY = "AGENT_IMAGE_DIGEST"


def read_image_bundle(directory):
    image = json.loads((directory / "agent-image-input.json").read_text())
    if not re.fullmatch(r"docker\.io/library/runtimeguard-r1r2-agent:pilot-[a-f0-9]{7,40}", image["image"]):
        raise ValueError("The replacement image must have a dedicated RuntimeGuard pilot tag")
    for field in ("manifest", "config", "archive"):
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", image[field]):
            raise ValueError(f"Invalid digest for {field}")
    digest = hashlib.sha256()
    with (directory / "agent-image.tar").open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    measured = "sha256:" + digest.hexdigest()
    if image["archive"] != measured:
        raise ValueError("The agent archive checksum differs")
    return image


def patch_component(bootstrap, label, workload, container):
    namespace, resource, _ = workload
    payload = {"spec": {"template": {"spec": {"containers": [container]}}}}
    bootstrap.kubectl(label, f"-n {namespace} patch {resource} --type strategic --patch-file /dev/stdin",
                      body=json.dumps(payload).encode())


def current_component(bootstrap, workload):
    namespace, resource, name = workload
    result = bootstrap.ssh(PILOT, f"{KUBECTL} -n {namespace} get {resource} -o json", timeout=15)
    result.check_returncode()
    pod = json.loads(result.stdout)["spec"]["template"]["spec"]
    container = next(row for row in pod["containers"] if row["name"] == name)
    digest, = (env for env in container["env"] if env["name"] == DIGEST_KEY)
    if "valueFrom" in digest or not digest.get("value"):
        raise ValueError(f"{resource} has no directly configured agent image digest")
    return {"name": name, "image": container["image"], "imagePullPolicy": container["imagePullPolicy"],
            "env": [digest]}


@contextmanager
def replacement_agent(bootstrap, directory, image):
    (bootstrap.out / "transition-image-input.json").write_text(json.dumps(image, indent=2) + "\n")

    def load_worker(worker):
        with (directory / "agent-image.tar").open("rb") as archive:
            result = subprocess.run(
                ["ssh", "-F", str(bootstrap.config), worker, "sudo -n /usr/local/bin/ctr -n k8s.io images import -"],
                stdin=archive, capture_output=True, timeout=160,
            )
        bootstrap.record(f"transition-image-import-{worker}", result)
        tag_filter = shlex.quote(f"name=={image['image']}")
        output = bootstrap.record(f"transition-image-inventory-{worker}", bootstrap.ssh(
            worker, f"sudo -n /usr/local/bin/ctr -n k8s.io images ls {tag_filter}", timeout=15))
        refs = [row.split()[:3] for row in output.splitlines()[1:] if row.strip()]
        if len(refs) != 1 or refs[0][0] != image["image"] or refs[0][2] != image["manifest"]:
            raise RuntimeError(f"{worker}: the imported tag does not resolve to the recorded manifest")

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(load_worker, WORKERS))
    previous = {resource: current_component(bootstrap, resource) for resource in (AGENT, OPERATOR)}
    image_digest = image["image"].rsplit(":", 1)[0] + "@" + image["manifest"]
    env = [{"name": DIGEST_KEY, "value": image_digest}]
    patched = []
    try:
        for workload, patch in ((OPERATOR, {"name": OPERATOR[2], "env": env}),
                                (AGENT, {"name": AGENT[2], "image": image["image"],
                                         "imagePullPolicy": "Never", "env": env})):
            patched.append(workload)
            patch_component(bootstrap, f"transition-image-patch-{workload[2]}", workload, patch)
        for namespace, resource, label in (OPERATOR, AGENT):
            bootstrap.kubectl(f"transition-image-ready-{label}", f"-n {namespace} rollout status "
                              f"{resource} --timeout=150s", timeout=170)
        result = bootstrap.ssh(PILOT, f"{KUBECTL} -n {AGENT[0]} get pods -l app=runtime-guard-agent -o json",
                               timeout=15)
        result.check_returncode()
        pods = [
            {"node": pod["spec"]["nodeName"], "image": c["image"], "image_id": c["imageID"], "ready": c["ready"]}
            for pod in json.loads(result.stdout)["items"] for c in pod["status"].get("containerStatuses", [])
            if c["name"] == AGENT[2]
        ]
        (bootstrap.out / "transition-image-running.json").write_text(json.dumps(pods, indent=2) + "\n")
        if (len(pods) != len(WORKERS) or {pod["node"] for pod in pods} != set(WORKERS)
                or any(not p["ready"] or not p["image_id"].endswith((image["manifest"], image["config"])) for p in pods)):
            raise RuntimeError("The two ready agent Pods do not report the recorded image identity")
        yield
    finally:
        try:
            if AGENT in patched:
                patch_component(bootstrap, "transition-image-restore-agent", AGENT, previous[AGENT])
        finally:
            if OPERATOR in patched:
                patch_component(bootstrap, "transition-image-restore-manager", OPERATOR, previous[OPERATOR])
