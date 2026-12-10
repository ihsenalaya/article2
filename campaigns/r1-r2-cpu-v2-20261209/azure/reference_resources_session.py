#!/usr/bin/env python3
"""Resume the named Azure resource qualification and verify deallocation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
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


def ensure_rgpilot_access(subscription, out, key, tag="runtimeguard-reference-resume"):
    public_key = subprocess.check_output(["ssh-keygen", "-y", "-f", key], text=True, timeout=10).strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [A-Za-z0-9@._-]+)?", public_key):
        raise ValueError("Expected the dedicated Ed25519 campaign public key")
    line = " ".join(public_key.split()[:2]) + " " + tag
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


def remove_series_access(subscription, tag):
    """Remove only the uniquely commented SSH grant for this direct session."""
    if not re.fullmatch(r"runtimeguard-direct-[a-f0-9]{32}", tag):
        raise ValueError("Unexpected temporary SSH key tag")
    script = ("set -eu; auth=/home/rgpilot/.ssh/authorized_keys; test ! -L \"$auth\"; "
              "if test -f \"$auth\"; then "
              f"sed -i '/ {tag}$/d' \"$auth\"; chown rgpilot:rgpilot \"$auth\"; "
              f"if grep -q ' {tag}$' \"$auth\"; then exit 1; fi; fi; echo RG_KEY_REMOVED")
    def remove(vm):
        raw = subprocess.check_output(
            ["az", "vm", "run-command", "invoke", "--subscription", subscription,
             "--resource-group", GROUP, "--name", vm, "--command-id", "RunShellScript",
             "--scripts", script, "--only-show-errors", "-o", "json"], timeout=180)
        if not any("RG_KEY_REMOVED" in r.get("message", "").splitlines() for r in json.loads(raw)["value"]):
            raise RuntimeError(f"{vm}: temporary key removal unconfirmed")
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(remove, EXPECTED))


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


def verify_mixed_role_binaries(tools):
    """Match the helpers that were uploaded during this archived qualification."""
    record = HERE / "qualification-20261209/mixed-roles-20261210T0740Z/binary-sha256.txt"
    expected = {}
    for line in record.read_text().splitlines():
        digest, filename = line.split()
        expected[Path(filename).name] = digest
    if set(expected) != {"r1r2-g1-runner", "r1r2-verify-evidence"}:
        raise ValueError("Incomplete mixed-role binary reference")
    for name, digest in expected.items():
        if hashlib.sha256((tools / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} differs from the archived pilot. Rebuild using protocol/freeze-candidate.md.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-out", type=Path, required=True)
    parser.add_argument("--access-key", type=Path, required=True, help="restricted dedicated SSH Ed25519 key")
    parser.add_argument("--known-hosts", type=Path, help="host keys verified in the existing scoped Azure session")
    parser.add_argument("--protected-signer", type=Path, help="run both protected conditions using a dedicated pilot signer")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--mixed-roles", action="store_true", help="run the short direct mixed-role qualification")
    modes.add_argument("--direct-series", action="store_true", help="run the amended ten-pair direct experiment")
    parser.add_argument("--frozen-commit", help="complete Git revision of the released direct experiment")
    parser.add_argument("--first-pair", type=int, choices=range(1,11), default=1,
                        help="resume at this preassigned pair in a new private session")
    args = parser.parse_args()
    key = args.access_key.resolve(strict=True)
    if key.stat().st_mode & 0o077:
        parser.error("The private access key must be restricted to its owner")
    direct = args.mixed_roles or args.direct_series
    if args.direct_series:
        from direct_series import freeze_inputs
        release = freeze_inputs(args.frozen_commit or "")
    elif args.frozen_commit or args.first_pair != 1:
        parser.error("--frozen-commit and --first-pair require --direct-series")
    if direct and not args.protected_signer:
        parser.error("The mixed-role qualification requires its dedicated pilot signer")
    if args.protected_signer:
        from run_protected_resource_windows import TETRAGON, run_protected_resources
        from verify_file_policy import TOOLS
        signer = args.protected_signer.resolve(strict=True)
        if signer.stat().st_mode & 0o077:
            parser.error("The pilot signing key must be restricted")
        apps = ("mint-test-decision", "collect-evidence", "verify-evidence")
        if direct:
            apps += ("g1-runner",)
            verify_mixed_role_binaries(TOOLS)
        for app in apps:
            if not (TOOLS / f"r1r2-{app}").is_file():
                parser.error(f"Build operator/bin/r1r2-{app} before launching the protected conditions")
        tetragon_manifest = gzip.decompress(TETRAGON.read_bytes())
        expected_digest = (TETRAGON.parent / "tetragon-rendered.sha256").read_text().strip()
        if hashlib.sha256(tetragon_manifest).hexdigest() != expected_digest:
            raise ValueError("The archived Tetragon chart rendering differs from its verified digest")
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
    if args.direct_series:
        inventory_lines = [json.loads(line) for line in (out / "start-inventory.jsonl").read_text().splitlines()]
        deallocated = {line["name"] for line in inventory_lines if line["event"] == "instance_status"
                       and line["power_states"] == ["PowerState/deallocated"]}
        if deallocated != set(EXPECTED):
            raise RuntimeError("The four campaign VMs must be idle before starting the direct session")
    for vm in EXPECTED:
        user = az("vm", "show", "--subscription", subscription, "--resource-group", GROUP, "--name", vm,
                  "--query", "osProfile.adminUsername")
        if user != "rgpilot":
            raise RuntimeError(f"{vm}: unexpected campaign SSH user")
    signal.signal(signal.SIGTERM, interrupt)
    status = {"formal": args.direct_series, "deallocation_exit": None, "reference_load": None}
    access_tag = None
    paused = False
    restore_dir = out / "runtimeguard-snapshot"
    try:
        for vm in EXPECTED:
            az("vm", "start", "--subscription", subscription, "--resource-group", GROUP, "--name", vm, "--no-wait")
        print("Started the existing four campaign VMs", flush=True)
        address = str(ipaddress.IPv4Address(az("network", "public-ip", "show", "--subscription", subscription,
                      "--resource-group", GROUP, "--name", "runtimeguard-pilot-public", "--query", "ipAddress")))
        config = ssh_config(out, key, ipaddress.IPv4Address(address))
        known = out / "known_hosts"
        if args.known_hosts:
            verified_keys = args.known_hosts.resolve(strict=True).read_bytes()
            if len(verified_keys.splitlines()) != 4:
                raise ValueError("Expected the four already verified Azure host keys")
            known.write_bytes(verified_keys)
        else:
            if args.direct_series:
                import uuid
                access_tag = "runtimeguard-direct-" + uuid.uuid4().hex
                host_keys = ensure_rgpilot_access(subscription, out, key, access_tag)
            else:
                host_keys = ensure_rgpilot_access(subscription, out, key)
            with known.open("x") as stream:
                for node, value in host_keys.items():
                    ip = address if node == PILOT else HOSTS[node.removeprefix("runtimeguard-")]
                    stream.write(f"{ip} {value}\n")
        configured = config.read_text().replace("StrictHostKeyChecking accept-new", "StrictHostKeyChecking yes")
        config.write_text(configured + "  HostKeyAlgorithms ssh-ed25519\n")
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
        print("Verified the archived worker kernel and isolated the cluster from RuntimeGuard", flush=True)
        image = json.loads(REFERENCE.read_text())
        if args.direct_series:
            from direct_series import run_series
            status["direct_series"] = run_series(bootstrap, restore_dir, signer, tetragon_manifest, release, args.first_pair)
        elif args.mixed_roles:
            from qualify_mixed_roles import qualify
            status["mixed_roles"] = qualify(bootstrap, restore_dir, signer, tetragon_manifest)
        elif args.protected_signer:
            status["protected_load"] = run_protected_resources(bootstrap, restore_dir, signer, image, tetragon_manifest)
        else:
            status["reference_load"] = run_reference_resources(bootstrap, image)
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            if paused:
                restore_snapshot(bootstrap, restore_dir)
                status["runtimeguard_restored"] = True
        finally:
            try:
                if access_tag:
                    status["temporary_access_removed"] = False
                    remove_series_access(subscription, access_tag)
                    status["temporary_access_removed"] = True
            finally:
                print("Deallocating the four campaign VMs", flush=True)
                status["deallocation_exit"] = subprocess.run([*deallocate, "--out", out / "deallocation.jsonl"]).returncode
                (out / "session.json").write_text(json.dumps(status, indent=2) + "\n")
    if status["deallocation_exit"] != 0:
        raise RuntimeError("The scoped Azure deallocation is unconfirmed")


if __name__ == "__main__":
    main()
