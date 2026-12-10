#!/usr/bin/env python3
"""Resume only the named Azure reference qualification and verify deallocation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time

from bootstrap_pilot import Bootstrap, CONTROL, KUBECTL, PILOT, WORKERS
from deallocate import EXPECTED, GROUP
from pilot_session import HOSTS, az, interrupt, ssh_config
from run_reference_resource_window import run_reference_resources
from verify_archived_kernel import ARCHIVED_KERNEL, IMAGE_KERNEL, archived_boot, wait_for_nodes
from verify_tetragon import RUNTIMEGUARD, stop_runtimeguard

HERE = Path(__file__).resolve().parent
REFERENCE = HERE / "qualification-20261209/reference-load-20261209T1945Z/workload-image-input.json"
HOST_KEY = re.compile(r"RUNTIMEGUARD_HOST_KEY (ssh-ed25519 [A-Za-z0-9+/=]+)")


def ensure_rgpilot_access(subscription, out, key):
    public_key = subprocess.check_output(["ssh-keygen", "-y", "-f", key], text=True, timeout=10).strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [A-Za-z0-9@._-]+)?", public_key):
        raise ValueError("Expected the dedicated Ed25519 campaign public key")
    line = " ".join(public_key.split()[:2]) + " runtimeguard-reference-resume"
    command = (
        "set -eu; "
        "test \"$(getent passwd rgpilot | cut -d: -f6)\" = /home/rgpilot; "
        "install -d -m 0700 -o rgpilot -g rgpilot /home/rgpilot/.ssh; "
        "auth=/home/rgpilot/.ssh/authorized_keys; "
        "test ! -L \"$auth\"; touch \"$auth\"; chown rgpilot:rgpilot \"$auth\"; chmod 0600 \"$auth\"; "
        f"line={shlex.quote(line)}; "
        "if ! grep -Fxq \"$line\" \"$auth\"; then printf '\\n%s\\n' \"$line\" >> \"$auth\"; fi; "
        "printf 'RUNTIMEGUARD_HOST_KEY '; cat /etc/ssh/ssh_host_ed25519_key.pub"
    )

    def host_key(name):
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                output = subprocess.run(
                    ["az", "vm", "run-command", "invoke", "--subscription", subscription,
                     "--resource-group", GROUP, "--name", name, "--command-id", "RunShellScript",
                     "--scripts", command, "--only-show-errors", "-o", "json"],
                    capture_output=True, timeout=100, check=False,
                )
            except subprocess.TimeoutExpired:
                time.sleep(8)
                continue
            if output.returncode:
                (out / f"{name}-access-attempt.stderr").write_bytes(output.stderr)
                time.sleep(8)
                continue
            payload = json.loads(output.stdout)
            messages = "\n".join(row.get("message", "") for row in payload.get("value", []))
            match = HOST_KEY.search(messages)
            diagnostics = {"vm": name, "host_key_received": bool(match),
                           "statuses": [row.get("code") for row in payload.get("value", [])]}
            (out / f"{name}-access.json").write_text(json.dumps(diagnostics, indent=2) + "\n")
            if match:
                return match.group(1)
            time.sleep(8)
        raise RuntimeError(f"{name}: Azure did not confirm the SSH access and guest host key")

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(zip(EXPECTED, pool.map(host_key, EXPECTED)))


def restore_snapshot(bootstrap, source):
    for label, _, _ in reversed(RUNTIMEGUARD):
        bootstrap.kubectl(f"restore-runtimeguard-{label}", "apply -f -",
                          body=(source / f"{label}.json").read_bytes(), timeout=65)


def snapshot_runtimeguard(bootstrap, source):
    source.mkdir(mode=0o700)
    for label, namespace, resource in RUNTIMEGUARD:
        result = bootstrap.ssh(PILOT, f"{KUBECTL} get -n {namespace} {resource} -o json", timeout=15)
        result.check_returncode()
        doc = json.loads(result.stdout)
        spec = {key: doc[key] for key in ("apiVersion", "kind", "metadata", "spec")}
        spec["metadata"] = {key: value for key, value in doc["metadata"].items()
                            if key in {"name", "namespace", "labels", "annotations"}}
        spec["metadata"].get("annotations", {}).pop("kubectl.kubernetes.io/last-applied-configuration", None)
        (source / f"{label}.json").write_text(json.dumps(spec, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-out", type=Path, required=True)
    parser.add_argument("--access-key", type=Path, required=True, help="restricted dedicated SSH Ed25519 key")
    args = parser.parse_args()
    key = args.access_key.resolve(strict=True)
    if key.stat().st_mode & 0o077:
        parser.error("The private access key must be restricted to its owner")
    out = args.private_out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    account = az("account", "show", "--query", "{id:id,name:name,isDefault:isDefault,state:state}")
    if (account.get("name"), account.get("isDefault"), account.get("state")) != ("FHIR", True, "Enabled"):
        raise RuntimeError("The enabled default FHIR subscription is required")
    subscription = account["id"]
    deallocate = [sys.executable, HERE / "deallocate.py", "--subscription", subscription]
    subprocess.run([*deallocate, "--verify-only", "--out", out / "start-inventory.jsonl"], check=True)
    inventory, = (json.loads(row)["machines"] for row in (out / "start-inventory.jsonl").read_text().splitlines()
                  if json.loads(row)["event"] == "inventory_verified")
    if {vm["name"]: vm["size"] for vm in inventory} != EXPECTED:
        raise RuntimeError("Incomplete campaign VM inventory")
    for vm in EXPECTED:
        user = az("vm", "show", "--subscription", subscription, "--resource-group", GROUP, "--name", vm,
                  "--query", "osProfile.adminUsername")
        if user != "rgpilot":
            raise RuntimeError(f"{vm}: unexpected campaign SSH user")
    signal.signal(signal.SIGTERM, interrupt)
    status = {"formal": False, "deallocation_exit": None, "reference_load": None}
    paused = False
    restore_dir = out / "runtimeguard-snapshot"
    try:
        for vm in EXPECTED:
            az("vm", "start", "--subscription", subscription, "--resource-group", GROUP, "--name", vm, "--no-wait")
        print("Started the existing four campaign VMs", flush=True)
        address = str(ipaddress.IPv4Address(az("network", "public-ip", "show", "--subscription", subscription,
                      "--resource-group", GROUP, "--name", "runtimeguard-pilot-public", "--query", "ipAddress")))
        host_keys = ensure_rgpilot_access(subscription, out, key)
        config = ssh_config(out, key, ipaddress.IPv4Address(address))
        known = out / "known_hosts"
        with known.open("x") as stream:
            for node, value in host_keys.items():
                ip = address if node == PILOT else HOSTS[node.removeprefix("runtimeguard-")]
                stream.write(f"{ip} {value}\n")
        configured = config.read_text().replace("StrictHostKeyChecking accept-new", "StrictHostKeyChecking yes")
        config.write_text(configured + "  HostKeyAlgorithms ssh-ed25519\n"
                          f'  ControlPath "{out}/ssh-%C"\n  ControlMaster auto\n  ControlPersist 90\n')
        bootstrap = Bootstrap(config, out / "qualification")
        bootstrap.wait(PILOT)
        wait_for_nodes(bootstrap, IMAGE_KERNEL, IMAGE_KERNEL, label="qualification-before-archive-nodes")
        same_boot = bootstrap.wait(CONTROL)
        snapshot_runtimeguard(bootstrap, restore_dir)
        paused = True
        stop_runtimeguard(bootstrap)
        for worker in WORKERS:
            archived_boot(bootstrap, worker)
        wait_for_nodes(bootstrap, ARCHIVED_KERNEL, IMAGE_KERNEL)
        status["control_plane_boot_preserved"] = bootstrap.wait(CONTROL) == same_boot
        if not status["control_plane_boot_preserved"]:
            raise RuntimeError("The control plane rebooted during worker kernel qualification")
        print("Verified the archived worker kernel and isolated reference condition", flush=True)
        status["reference_load"] = run_reference_resources(bootstrap, json.loads(REFERENCE.read_text()))
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            if paused:
                restore_snapshot(bootstrap, restore_dir)
                status["runtimeguard_restored"] = True
        finally:
            print("Deallocating the four campaign VMs", flush=True)
            status["deallocation_exit"] = subprocess.run([*deallocate, "--out", out / "deallocation.jsonl"]).returncode
            (out / "session.json").write_text(json.dumps(status, indent=2) + "\n")
    if status["deallocation_exit"] != 0:
        raise RuntimeError("The scoped Azure deallocation is unconfirmed")


if __name__ == "__main__":
    main()
