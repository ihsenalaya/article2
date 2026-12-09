#!/usr/bin/env python3
"""Verify a one-boot qualification of the historical kernel on campaign VMs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import ipaddress
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from bootstrap_pilot import Bootstrap, CONTROL, HERE, KUBECTL, PILOT, WORKERS
from deallocate import EXPECTED, GROUP
from pilot_session import az, interrupt, ssh_config
from run_protected_load import protected_load, tetragon_load
from run_reference_load import archive_image, read_workload_bundle, run_reference_load
from transition_agent_image import read_image_bundle, replacement_agent
from verify_direct_ops import verify_runtimeguard_ops, verify_tetragon_ops
from verify_file_policy import TOOLS, check_file_policy
from verify_permission_transition import verify_permission_transition
from verify_recreation import verify_runtimeguard_recreation, verify_tetragon_recreation
from verify_tetragon import SELECTOR, restore_runtimeguard, stop_runtimeguard, verify_tetragon

ARCHIVED_KERNEL = "6.8.0-1064-azure"
IMAGE_KERNEL = "6.8.0-1074-azure"


def archived_boot(bootstrap, host):
    boot = bootstrap.wait(host)
    response = bootstrap.prepare(host, "prepare-archived-kernel", timeout=480)
    if "reboot_required " in response:
        bootstrap.ssh(host, "sudo -n systemctl reboot --no-block", timeout=15)
        bootstrap.wait(host, former_boot_id=boot)
    version = bootstrap.record(f"{host}-archived-kernel", bootstrap.ssh(host, "uname -r"))
    if version.strip() != ARCHIVED_KERNEL:
        raise RuntimeError(f"{host} did not boot the archived kernel")
    if host in WORKERS:
        bootstrap.prepare(host, "verify-bpf")


def wait_for_nodes(bootstrap, kernel, control_plane_kernel, *, label="qualification-nodes"):
    deadline = time.monotonic() + 180
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        path = bootstrap.out / f"{label}-attempt-{attempt:02}.json"
        try:
            output = bootstrap.ssh(PILOT, f"{KUBECTL} --request-timeout=6s get nodes -o json", timeout=14)
        except subprocess.TimeoutExpired:
            path.write_text('{"status":"command_timeout"}\n')
            continue
        if output.returncode:
            path.write_text(json.dumps({"exit_code": output.returncode,
                                       "stderr": output.stderr.decode(errors="replace")}, indent=2) + "\n")
        else:
            nodes = json.loads(output.stdout)["items"]
            versions = {n["metadata"]["name"]: n["status"]["nodeInfo"]["kernelVersion"] for n in nodes}
            ready = {n["metadata"]["name"] for n in nodes
                     if any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])}
            same_workers = all(versions.get(host) == kernel for host in WORKERS)
            control_plane_matches = control_plane_kernel is None or versions.get(CONTROL) == control_plane_kernel
            if same_workers and control_plane_matches and ready == {CONTROL, *WORKERS} and set(versions) == ready:
                bootstrap.record(label, output)
                return versions
            path.write_text(json.dumps({"versions": versions, "ready": sorted(ready)}, indent=2) + "\n")
        time.sleep(4)
    raise RuntimeError(f"The Kubernetes nodes did not converge on {kernel} before the qualification deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-session", type=Path, required=True)
    parser.add_argument("--ssh-key", type=Path, required=True)
    parser.add_argument("--private-out", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--image-kernel", action="store_true", help="qualify the Marketplace image kernel without a GRUB override")
    mode.add_argument("--archive-workers-only", action="store_true",
                      help="boot the archived kernel on the workers with the control plane on the image kernel")
    parser.add_argument("--worker-kernel", help="expected kernel shared by the two workers in an image-kernel check")
    parser.add_argument("--tetragon-manifest", type=Path, help="qualify the rendered Tetragon comparator instead of RuntimeGuard")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--direct-operations", action="store_true", help="check the benign direct exec and TCP pilot")
    checks.add_argument("--recreation", action="store_true", help="check same-name fixture Pod recreation")
    checks.add_argument("--permission-transition", action="store_true", help="check a signed file permission change under reads")
    checks.add_argument("--reference-workload-bundle", type=Path,
                        help="run the ten-Pod, positive reference load pilot with this verified OCI bundle")
    checks.add_argument("--protected-workload-bundle", type=Path,
                        help="run Tetragon and corrected RuntimeGuard at the verified reference load")
    checks.add_argument("--tetragon-workload-bundle", type=Path,
                        help="repeat only the Tetragon load check with the projected file selector")
    parser.add_argument("--transition-watch-proofs", action="store_true",
                        help="collect each signed permission generation before continuing")
    parser.add_argument("--transition-agent-bundle", type=Path,
                        help="replace the RuntimeGuard agent temporarily with this verified OCI bundle")
    args = parser.parse_args()
    if args.reference_workload_bundle and (not args.archive_workers_only or args.tetragon_manifest):
        parser.error("--reference-workload-bundle requires isolated archived workers")
    if args.tetragon_workload_bundle and not (args.archive_workers_only and args.tetragon_manifest):
        parser.error("--tetragon-workload-bundle requires archived workers and a comparator manifest")
    workload_directory = args.reference_workload_bundle or args.protected_workload_bundle or args.tetragon_workload_bundle
    workload_image = read_workload_bundle(workload_directory) if workload_directory else None
    if args.protected_workload_bundle and not (args.archive_workers_only and args.tetragon_manifest
                                               and args.transition_agent_bundle):
        parser.error("--protected-workload-bundle requires archived workers and both protection inputs")
    if args.transition_agent_bundle and not (args.transition_watch_proofs or args.protected_workload_bundle):
        parser.error("--transition-agent-bundle requires --transition-watch-proofs")
    agent_image = read_image_bundle(args.transition_agent_bundle) if args.transition_agent_bundle else None
    if args.transition_watch_proofs and not args.permission_transition:
        parser.error("--transition-watch-proofs requires --permission-transition")
    if args.transition_watch_proofs and not (TOOLS / "r1r2-collect-evidence").is_file():
        parser.error("Build operator/bin/r1r2-collect-evidence before using --transition-watch-proofs")
    if (args.direct_operations or args.recreation or args.permission_transition) and not args.archive_workers_only:
        parser.error("The direct operations, recreation and permission transition checks require --archive-workers-only")
    if args.permission_transition and args.tetragon_manifest:
        parser.error("--permission-transition uses the signed RuntimeGuard decision path")
    if args.tetragon_manifest and not args.archive_workers_only:
        parser.error("--tetragon-manifest requires --archive-workers-only")
    if args.worker_kernel and (not args.image_kernel or not re.fullmatch(r"\d+\.\d+\.\d+-\d+-azure", args.worker_kernel)):
        parser.error("--worker-kernel requires --image-kernel and an exact Azure kernel release")
    previous = json.loads((args.previous_session / "session.json").read_text())
    prior_checks = [json.loads((args.previous_session / "bootstrap" / name).read_text())
                    for name in ("nodes-ready.json", "runtimeguard-operator-ready.json", "runtimeguard-agent-ready.json")]
    if previous["deallocation_exit"] != 0 or any(check["exit_code"] != 0 for check in prior_checks):
        raise RuntimeError("Archive qualification requires a recorded ready cluster and a verified deallocation")
    tetragon_manifest = args.tetragon_manifest.read_bytes() if args.tetragon_manifest else None
    key = args.ssh_key.resolve(strict=True)
    previous_known_hosts = (args.previous_session / "known_hosts").read_bytes()
    out = args.private_out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    account = az("account", "show", "--query", "{id:id,name:name,isDefault:isDefault,state:state}")
    if account["name"] != "FHIR" or not account["isDefault"] or account["state"] != "Enabled":
        raise RuntimeError("The enabled default FHIR subscription is required")
    subscription = account["id"]
    deallocate = [sys.executable, HERE / "deallocate.py", "--subscription", subscription]
    subprocess.run([*deallocate, "--verify-only", "--out", out / "start-inventory.jsonl"], check=True)
    inventory = next(json.loads(line)["machines"] for line in (out / "start-inventory.jsonl").read_text().splitlines()
                     if json.loads(line)["event"] == "inventory_verified")
    if {vm["name"]: vm["size"] for vm in inventory} != EXPECTED:
        raise RuntimeError("Incomplete campaign host inventory")

    signal.signal(signal.SIGTERM, interrupt)
    kernel = (args.worker_kernel or IMAGE_KERNEL) if args.image_kernel else ARCHIVED_KERNEL
    control_plane_kernel = None if args.image_kernel else ARCHIVED_KERNEL
    if args.archive_workers_only:
        control_plane_kernel = IMAGE_KERNEL
    status = {"qualification_kernel": kernel, "booted_archive_kernel": False, "nodes_ready": False, "hooks_verified": False,
              "file_policy_verified": False, "deallocation_exit": None}
    if args.archive_workers_only:
        status["archive_workers_only"] = True
    runtimeguard_paused = False
    try:
        for vm in EXPECTED:
            az("vm", "start", "--subscription", subscription, "--resource-group", GROUP, "--name", vm, "--no-wait")
        address = az("network", "public-ip", "show", "--subscription", subscription, "--resource-group", GROUP,
                     "--name", "runtimeguard-pilot-public", "--query", "ipAddress")
        config = ssh_config(out, key, ipaddress.IPv4Address(address))
        (out / "known_hosts").write_bytes(previous_known_hosts)
        bootstrap = Bootstrap(config, out / "qualification")
        bootstrap.wait(PILOT)
        if args.archive_workers_only:
            wait_for_nodes(bootstrap, IMAGE_KERNEL, IMAGE_KERNEL, label="qualification-before-archive-nodes")
            control_plane_boot = bootstrap.wait(CONTROL)
            if tetragon_manifest or workload_image:
                runtimeguard_paused = True
                stop_runtimeguard(bootstrap)
            for worker in WORKERS:
                archived_boot(bootstrap, worker)
                bootstrap.kubectl(f"{worker}-control-plane-ready", "--request-timeout=8s get --raw=/readyz", timeout=16)
            status["booted_archive_kernel"] = True
        else:
            with ThreadPoolExecutor(max_workers=3) as pool:
                if args.image_kernel:
                    list(pool.map(bootstrap.wait, (CONTROL, *WORKERS)))
                    list(pool.map(lambda host: bootstrap.prepare(host, "verify-bpf"), WORKERS))
                else:
                    list(pool.map(lambda host: archived_boot(bootstrap, host), (CONTROL, *WORKERS)))
                    status["booted_archive_kernel"] = True
        versions = wait_for_nodes(bootstrap, kernel, control_plane_kernel)
        if args.archive_workers_only:
            status["control_plane_boot_preserved"] = bootstrap.wait(CONTROL) == control_plane_boot
            if not status["control_plane_boot_preserved"]:
                raise RuntimeError("The control plane rebooted during worker kernel qualification")
        status["nodes_ready"] = True
        status["control_plane_kernel"] = versions[CONTROL]
        if args.protected_workload_bundle:
            status["protected_load"] = protected_load(bootstrap, args.previous_session, workload_directory,
                                                      workload_image, tetragon_manifest,
                                                      args.transition_agent_bundle, agent_image)
        elif args.tetragon_workload_bundle:
            archive_image(bootstrap, workload_directory, workload_image)
            status["tetragon_load"] = tetragon_load(bootstrap, workload_image, tetragon_manifest, projected_file=True)
        elif workload_image:
            status["reference_load"] = run_reference_load(bootstrap, args.reference_workload_bundle, workload_image)
        elif tetragon_manifest and args.recreation:
            result = verify_tetragon(bootstrap, tetragon_manifest, check=verify_tetragon_recreation)
            status["recreation"] = result
            if not result["verified"]:
                raise RuntimeError("The direct Tetragon recreation effects differed from the pilot checks")
        elif tetragon_manifest and args.direct_operations:
            result = verify_tetragon(bootstrap, tetragon_manifest, check=verify_tetragon_ops)
            status["direct_operations"] = result
            if not result["verified"]:
                raise RuntimeError("The direct Tetragon operations differed from the pilot checks")
        elif tetragon_manifest:
            results = verify_tetragon(bootstrap, tetragon_manifest)
            status["tetragon_direct_file_denial"] = results
            if not all(results.values()):
                raise RuntimeError("Tetragon did not reproduce both direct file denials")
        else:
            image_scope = (replacement_agent(bootstrap, args.transition_agent_bundle, agent_image)
                           if agent_image else nullcontext())
            with image_scope:
                bootstrap.kubectl("qualification-agent-ready", "-n runtime-guard-agent-system rollout status "
                                  "daemonset/runtime-guard-agent --timeout=150s", timeout=170)
                bootstrap.check_links()
                status["hooks_verified"] = True
                signer = args.previous_session / "bootstrap" / "scheduler-signing-key.json"
                if args.permission_transition:
                    status["permission_transition"] = verify_permission_transition(
                        bootstrap, signer, watch_proofs=args.transition_watch_proofs)
                elif args.recreation:
                    result = verify_runtimeguard_recreation(bootstrap, signer)
                    status["recreation"] = result
                    if not result["verified"]:
                        raise RuntimeError("The direct RuntimeGuard recreation effects differed from the pilot checks")
                elif args.direct_operations:
                    result = verify_runtimeguard_ops(bootstrap, signer)
                    status["direct_operations"] = result
                    if not result["verified"]:
                        raise RuntimeError("The direct RuntimeGuard operations differed from the pilot checks")
                else:
                    check_file_policy(bootstrap, signer)
                    status["file_policy_verified"] = True
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            if runtimeguard_paused:
                pods = json.loads(bootstrap.kubectl("remaining-tetragon-pods",
                                  f"-n kube-system get pods -l {SELECTOR} -o json"))
                if pods["items"]:
                    raise RuntimeError("Tetragon Pods still present before restoring RuntimeGuard")
                restore_runtimeguard(bootstrap, args.previous_session / "bootstrap")
                status["runtimeguard_restored"] = True
        finally:
            status["deallocation_exit"] = subprocess.run([*deallocate, "--out", out / "deallocation.jsonl"]).returncode
            (out / "session.json").write_text(json.dumps(status, indent=2) + "\n")
    if status["deallocation_exit"] != 0:
        raise RuntimeError("Campaign VM deallocation is unconfirmed")


if __name__ == "__main__":
    main()
