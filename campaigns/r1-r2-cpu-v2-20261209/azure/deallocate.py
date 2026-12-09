#!/usr/bin/env python3
"""Deallocate only tagged RuntimeGuard campaign VMs and verify their state."""
import argparse
import datetime
import json
from pathlib import Path
import subprocess
import time

CAMPAIGN = "runtimeguard-r1r2-cpu-v2-20261209"
GROUP = "rg-" + CAMPAIGN
EXPECTED = {
    "runtimeguard-control-plane": "Standard_D4s_v7",
    "runtimeguard-worker-a": "Standard_D8s_v7",
    "runtimeguard-worker-b": "Standard_D8s_v7",
    "runtimeguard-pilot": "Standard_D4s_v7",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", required=True, help="subscription ID for this campaign")
    parser.add_argument("--out", type=Path, required=True, help="new local audit journal path")
    parser.add_argument("--verify-only", action="store_true", help="read state without deallocating")
    args = parser.parse_args()
    with args.out.open("x", encoding="utf-8") as journal:
        def record(event, **fields):
            stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            journal.write(json.dumps({"time_utc": stamp, "event": event, **fields}) + "\n")
            journal.flush()

        def run(*cmd):
            call = subprocess.run(
                ["az", *cmd, "--subscription", args.subscription, "--output", "json", "--only-show-errors"],
                capture_output=True, text=True, timeout=300, check=False,
            )
            if call.returncode:
                record("azure_cli_failed", verb=list(cmd[:2]), exit_code=call.returncode)
                # CLI diagnostics can contain subscription or resource IDs.
                raise RuntimeError(f"Azure CLI failed for {' '.join(cmd[:2])}. See local Azure CLI diagnostics.")
            return json.loads(call.stdout) if call.stdout.strip() else None

        if not run("group", "exists", "--name", GROUP):
            record("group_absent", group=GROUP)
            return
        group = run("group", "show", "--name", GROUP, "--query", "{campaign:tags.campaign,location:location}")
        if group != {"campaign": CAMPAIGN, "location": "eastus2"}:
            raise RuntimeError("group name, region and campaign tag must match")

        machines = run("vm", "list", "--resource-group", GROUP,
                       "--query", "[].{name:name,size:hardwareProfile.vmSize,campaign:tags.campaign,role:tags.role}")
        for machine in machines:
            name = machine["name"]
            if (name not in EXPECTED or machine["size"] != EXPECTED[name]
                    or machine["campaign"] != CAMPAIGN or name != "runtimeguard-" + (machine["role"] or "")):
                record("inventory_mismatch")
                raise RuntimeError("VM inventory does not match the permitted campaign names and tags")
        record("inventory_verified", machines=machines)
        failed_requests = []
        if not args.verify_only:
            for machine in machines:
                name = machine["name"]
                try:
                    run("vm", "deallocate", "--resource-group", GROUP, "--name", name, "--no-wait")
                except (RuntimeError, subprocess.TimeoutExpired):
                    failed_requests.append(name)
                    record("deallocation_request_failed", name=name)
                else:
                    record("deallocation_requested", name=name)
        deadline = time.monotonic() + 300
        remaining = {m["name"] for m in machines}
        while remaining:
            for name in sorted(remaining):
                try:
                    codes = run("vm", "get-instance-view", "--resource-group", GROUP, "--name", name,
                                "--query", "instanceView.statuses[?starts_with(code, 'PowerState/')].code")
                except (RuntimeError, subprocess.TimeoutExpired):
                    record("instance_status_unavailable", name=name)
                    continue
                record("instance_status", name=name, power_states=codes)
                if codes == ["PowerState/deallocated"]:
                    remaining.remove(name)
            if args.verify_only:
                break
            if remaining and time.monotonic() >= deadline:
                break
            if remaining:
                time.sleep(5)
        record("verification_finished", unconfirmed=sorted(remaining), failed_requests=failed_requests)
        if remaining:
            raise SystemExit(2)


if __name__ == "__main__":
    main()
