#!/usr/bin/env python3
"""Apply the checked pilot plan and deallocate its VMs after bootstrap or failure."""
import argparse
import ipaddress
import json
from pathlib import Path
import signal
import subprocess
import sys

from deallocate import GROUP

HERE = Path(__file__).resolve().parent
TERRAFORM = ["terraform", f"-chdir={HERE / 'infra'}"]
HOSTS = {"control-plane": "10.44.1.10", "worker-a": "10.44.1.20", "worker-b": "10.44.1.21", "pilot": "10.44.1.30"}


def az(*options):
    raw = subprocess.check_output(["az", *options, "--only-show-errors", "-o", "json"], text=True, timeout=40)
    return json.loads(raw) if raw.strip() else None


def ssh_config(directory, key, pilot_address):
    config = directory / "ssh_config"
    with config.open("x", encoding="utf-8") as out:
        for role, address in HOSTS.items():
            target = pilot_address if role == "pilot" else address
            out.write(f"Host runtimeguard-{role}\n  HostName {target}\n")
            if role != "pilot":
                out.write("  ProxyJump runtimeguard-pilot\n")
        out.write(f'Host *\n  User rgpilot\n  IdentityFile "{key}"\n')
        out.write(f'  UserKnownHostsFile "{directory / "known_hosts"}"\n')
        out.write("  StrictHostKeyChecking accept-new\n  IdentitiesOnly yes\n  BatchMode yes\n  ConnectTimeout 8\n")
    config.chmod(0o600)
    return config


def run_logged(command, path):
    with path.open("x") as log:
        return subprocess.run(command, stdout=log, stderr=subprocess.STDOUT).returncode


def interrupt(signum, _frame):
    raise KeyboardInterrupt(f"signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--ssh-key", required=True, type=Path)
    parser.add_argument("--private-out", required=True, type=Path)
    parser.add_argument("--verify-file-policy", action="store_true", help="run the direct signed fixture check after bootstrap")
    parser.add_argument("--submit-with-reported-quota-shortfall", action="store_true",
                        help="submit the unchanged plan to Azure when the operator explicitly requests an allocation attempt")
    args = parser.parse_args()
    plan = args.plan.resolve(strict=True)
    key = args.ssh_key.resolve(strict=True)
    out = args.private_out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    if key.stat().st_mode & 0o077:
        parser.error("SSH private key must be restricted to the current user")

    account = az("account", "show", "--query", "{id:id,name:name,isDefault:isDefault,state:state}")
    if account["name"] != "FHIR" or not account["isDefault"] or account["state"] != "Enabled":
        raise RuntimeError("The enabled default FHIR subscription is required")
    subscription = account["id"]
    if az("group", "exists", "--subscription", subscription, "--name", GROUP):
        raise RuntimeError("The campaign group already exists; preserve its state before recovery")
    quota = az("vm", "list-usage", "--subscription", subscription, "--location", "eastus2", "--query",
               "[?name.value=='StandardDsv7Family'||name.value=='cores'].{family:name.value,used:currentValue,limit:limit}")
    (out / "quota.json").write_text(json.dumps(quota, indent=2) + "\n")
    available = {row["family"]: int(row["limit"]) - int(row["used"]) for row in quota}
    if not {"cores", "StandardDsv7Family"}.issubset(available):
        raise RuntimeError("Both Azure quota counters are required")
    quota_shortfall = min(available["cores"], available["StandardDsv7Family"]) < 24
    if quota_shortfall and not args.submit_with_reported_quota_shortfall:
        raise RuntimeError("The campaign requires 24 available regional and Dsv7-family vCPUs")
    raw = subprocess.check_output([*TERRAFORM, "show", "-json", plan], timeout=30)
    variables = json.loads(raw)["variables"]
    actual_key = subprocess.check_output(["ssh-keygen", "-y", "-f", key], text=True, timeout=10).split()[:2]
    if variables["subscription_id"]["value"] != subscription or variables["ssh_public_key"]["value"].split()[:2] != actual_key:
        raise RuntimeError("The plan subscription or SSH key does not match the session")
    if variables["admin_username"]["value"] != "rgpilot":
        raise RuntimeError("The planned SSH user differs from the pilot configuration")
    summary = subprocess.check_output([sys.executable, HERE / "plan_summary.py"], input=raw, timeout=30)
    (out / "plan-summary.json").write_bytes(summary)
    signal.signal(signal.SIGTERM, interrupt)
    status = {"bootstrap": "not_completed", "deallocation_exit": None,
              "quota_shortfall_reported": quota_shortfall, "terraform_apply_exit": None}
    try:
        print("Applying the validated, create-only campaign plan", flush=True)
        exit_code = run_logged([*TERRAFORM, "apply", "-input=false", "-no-color", plan], out / "terraform-apply.log")
        status["terraform_apply_exit"] = exit_code
        if exit_code:
            raise RuntimeError(f"Terraform apply returned {exit_code}; inspect the restricted session log")
        address = az("network", "public-ip", "show", "--subscription", subscription, "--resource-group", GROUP,
                     "--name", "runtimeguard-pilot-public", "--query", "ipAddress")
        config = ssh_config(out, key, ipaddress.IPv4Address(address))
        print("Checking and bootstrapping the four campaign hosts", flush=True)
        bootstrap = [sys.executable, HERE / "bootstrap_pilot.py", "--ssh-config", config, "--out", out / "bootstrap"]
        if args.verify_file_policy:
            bootstrap.append("--verify-file-policy")
        exit_code = run_logged(bootstrap, out / "bootstrap.log")
        if exit_code:
            raise RuntimeError(f"Pilot bootstrap returned {exit_code}; inspect the restricted session log")
        status["bootstrap"] = "passed"
        status["file_policy_verified"] = args.verify_file_policy
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        print("Deallocating campaign VMs and checking their power states", flush=True)
        status["deallocation_exit"] = subprocess.run([sys.executable, HERE / "deallocate.py",
            "--subscription", subscription, "--out", out / "deallocation.jsonl"]).returncode
        (out / "session.json").write_text(json.dumps(status, indent=2) + "\n")
    if status["deallocation_exit"] != 0:
        raise RuntimeError("Campaign VM deallocation is unconfirmed")


if __name__ == "__main__":
    main()
