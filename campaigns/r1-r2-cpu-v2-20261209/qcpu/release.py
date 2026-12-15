"""Check CPU VM identities and release only the explicitly leased subset.

The default mode never mutates Azure. The private lease file lives outside Git.
All lease holders must use the same local lock directory and ledger.
"""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"azure"))
from deallocate import GROUP, EXPECTED, CAMPAIGN


def targets(inventory, selected, lease, owner):
    if not selected or len(set(selected)) != len(selected):
        raise ValueError("Empty or duplicate scope")
    index = {x["name"]: x for x in inventory}
    if len(index) != len(inventory):
        raise ValueError("Ambiguous names")
    for name in selected:
        x = index.get(name)
        if name not in EXPECTED or not x or x["size"] != EXPECTED[name] or "runtimeguard-"+x["role"] != name or (
                x["campaign"] != CAMPAIGN or x["location"] != "eastus2"):
            raise ValueError("Unexpected CPU VM")
        record = lease.get(name)
        if not record or record["holders"] != [owner] or record["vmId"] != x["vmId"] or not x["vmId"]:
            raise ValueError("Unreserved, replaced or shared CPU VM")
    return [index[n] for n in selected]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--vm", action="append", required=True, choices=sorted(EXPECTED))
    parser.add_argument("--lease", type=Path, help="private current reservation ledger")
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if args.release and not args.lease:
        parser.error("--release needs a lease file")
    os.umask(0o077)

    def az(*cmd):
        p = subprocess.run(["az",*cmd,"--subscription",args.subscription,"--only-show-errors","-o","json"],
                           timeout=45,capture_output=True,check=False)
        if p.returncode:
            raise RuntimeError("Azure operation failed: "+" ".join(cmd[:2]))
        return json.loads(p.stdout) if p.stdout.strip() else None

    with args.out.open("x") as stream:
        def log(name, state):
            stream.write(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                         name=name,state=state))+"\n")
            stream.flush()
            os.fsync(stream.fileno())

        if args.release:
            lock = args.lease.with_suffix(".lock").open("a")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ledger = json.loads(args.lease.read_text())
        account = az("account","show","--query","{name:name,state:state,id:id,tenantId:tenantId}")
        if account["name"] != "FHIR" or account["state"] != "Enabled" or account["id"] != args.subscription:
            raise ValueError("Unconfirmed subscription")
        group = az("group","show","--name",GROUP,"--query","{location:location,tags:{campaign:tags.campaign}}")
        if group["location"] != "eastus2" or group["tags"]["campaign"] != CAMPAIGN:
            raise ValueError("Unexpected group")
        inventory = az("vm","list","-g",GROUP,"--query",
                       "[].{name:name,vmId:vmId,location:location,role:tags.role,campaign:tags.campaign,size:hardwareProfile.vmSize}")
        if args.release:
            if ledger["subscription"] != account["id"] or ledger["tenant"] != account["tenantId"]:
                raise ValueError("Lease account mismatch")
            leases = ledger["machines"]
        else:
            leases = {x["name"]:dict(vmId=x["vmId"],holders=["QCPU"]) for x in inventory}
        machines = targets(inventory,args.vm,leases,"QCPU")
        pending = set(args.vm)
        deadline = time.monotonic()+300
        for machine in machines:
            name = machine["name"]
            if args.release:
                try:
                    az("vm","deallocate","-g",GROUP,"-n",name,"--no-wait")
                    log(name,"requested")
                except (RuntimeError,subprocess.TimeoutExpired):
                    log(name,"request_unconfirmed")
        while pending:
            for name in sorted(pending):
                try:
                    states = az("vm","get-instance-view","-g",GROUP,"-n",name,
                                "--query","instanceView.statuses[?starts_with(code, 'PowerState/')].code")
                except (RuntimeError,subprocess.TimeoutExpired):
                    log(name,"unknown")
                    continue
                log(name,states)
                if states == ["PowerState/deallocated"]:
                    pending.remove(name)
            if not args.release or time.monotonic() >= deadline:
                break
            if pending:
                time.sleep(5)
        if pending:
            raise SystemExit("Unconfirmed deallocation: "+", ".join(sorted(pending)))


if __name__ == "__main__":
    main()
