#!/usr/bin/env python3
"""Remove the verified, dedicated Azure pilot resource group after archiving."""
import argparse
import datetime
import json
from pathlib import Path
import subprocess
import sys
import time

from deallocate import CAMPAIGN, EXPECTED, GROUP
from pilot_session import HERE, az

RESOURCE_NAMES = {
    "microsoft.compute/virtualmachines": set(EXPECTED),
    "microsoft.compute/disks": {name + "-os" for name in EXPECTED},
    "microsoft.network/publicipaddresses": {name + "-public" for name in EXPECTED},
    "microsoft.network/networkinterfaces": {name + "-nic" for name in EXPECTED},
    "microsoft.network/virtualnetworks": {"runtimeguard-vnet"},
    "microsoft.network/networksecuritygroups": {"runtimeguard-nsg"},
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archived-session", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    archive = json.loads((args.archived_session / "session.json").read_text())
    if archive.get("deallocation_exit") != 0:
        raise RuntimeError("Archive a session with verified deallocation before removing its group")
    account = az("account", "show", "--query", "{id:id,name:name,isDefault:isDefault,state:state}")
    if account["name"] != "FHIR" or not account["isDefault"] or account["state"] != "Enabled":
        raise RuntimeError("The enabled default FHIR subscription is required")
    subscription = account["id"]
    with args.out.open("x", encoding="utf-8") as journal:
        def emit(event, **fields):
            stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
            journal.write(json.dumps({"utc": stamp, "event": event, **fields}) + "\n")
            journal.flush()

        group = az("group", "show", "--subscription", subscription, "--name", GROUP,
                   "--query", "{name:name,location:location,campaign:tags.campaign}")
        if group != {"name": GROUP, "location": "eastus2", "campaign": CAMPAIGN}:
            raise RuntimeError("Group scope differs")
        resources = az("resource", "list", "--subscription", subscription, "--resource-group", GROUP,
                       "--query", "[].{name:name,type:type}")
        actual = {(item["type"].lower(), item["name"]) for item in resources}
        expected = {(typ, name) for typ, names in RESOURCE_NAMES.items() for name in names}
        apply_exit = archive.get("terraform_apply_exit")
        partial_apply = type(apply_exit) is int and apply_exit != 0
        if actual - expected or (not partial_apply and expected - actual):
            emit("inventory_mismatch", resources=resources)
            raise RuntimeError("Resource inventory differs from the dedicated pilot plan")
        emit("inventory_verified", group=group, resources=resources, partial_apply=partial_apply)
        check = args.out.with_suffix(".power-states.jsonl")
        subprocess.run([sys.executable, HERE / "deallocate.py", "--verify-only", "--subscription", subscription,
                        "--out", check], check=True)
        az("group", "delete", "--subscription", subscription, "--name", GROUP, "--yes", "--no-wait")
        emit("delete_requested")
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            if not az("group", "exists", "--subscription", subscription, "--name", GROUP):
                emit("group_absent", name=GROUP)
                return
            time.sleep(7)
        emit("deletion_unconfirmed", name=GROUP)
        raise RuntimeError("Group deletion is unconfirmed")


if __name__ == "__main__":
    main()
