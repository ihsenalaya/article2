#!/usr/bin/env python3
"""Align the initial image kernel, then run the frozen direct-session driver."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

COMMIT="49034eb12d2171369b330df1c87973d6fa37e2ea"
KERNEL="6.8.0-1074-azure"
PREPARE=rb'''set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[[ $(hostname -s) == "$1" && $(dpkg --print-architecture) == amd64 ]]
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 22.04 ]]
k=6.8.0-1074-azure
pkg=linux-image-$k
mods=linux-modules-$k
version='6.8.0-1074.83~22.04.1'
for name in "$pkg" "$mods"; do
  if [[ $(dpkg-query -W -f='${Status} ${Version}' "$name" 2>/dev/null || true) != "install ok installed $version" ]]; then
    apt-get -o Acquire::Retries=2 -o Acquire::AllowInsecureRepositories=false update -qq
    apt-get -o APT::Get::AllowUnauthenticated=false -o Acquire::AllowInsecureRepositories=false -o DPkg::Lock::Timeout=60 install --no-remove --no-install-recommends -y "$pkg=$version" "$mods=$version"
    break
  fi
done
for name in "$pkg" "$mods"; do
  test "$(dpkg-query -W -f='${Status} ${Version}' "$name")" = "install ok installed $version"
done
signed_source=$(dpkg-query -W -f='${source:Package}' "$pkg")
[[ $signed_source == linux-signed-azure || $signed_source == linux-signed-azure-6.8 ]]
test -s "/boot/vmlinuz-$k"
test -s "/boot/initrd.img-$k"
# dpkg owns the signed image, and its package digest must match the installed file.
path="boot/vmlinuz-$k"
spec=$(awk -v path="$path" '$2==path {print $1}' "/var/lib/dpkg/info/$pkg.md5sums")
[[ $spec =~ ^[0-9a-f]{32}$ ]]
actual=$(md5sum "/$path"); [[ ${actual%% *} == "$spec" ]]
printf 'package=%s version=%s source=%s\n' "$pkg" "$version" "$signed_source"
if [[ $(uname -r) == "$k" ]]; then echo 'one_boot=not_needed'; exit 0; fi
update-grub
menu=$(sed -n "s/^submenu .*'\(gnulinux-advanced-[^']*\)'.*/\1/p" /boot/grub/grub.cfg)
entry=$(sed -n "s/^[[:space:]]*menuentry .*'\(gnulinux-6\.8\.0-1074-azure-advanced-[^']*\)'.*/\1/p" /boot/grub/grub.cfg)
[[ $menu =~ ^gnulinux-advanced-[a-zA-Z0-9-]+$ && $entry =~ ^gnulinux-[a-zA-Z0-9.-]+$ ]]
grub-reboot "$menu>$entry"
grub-editenv /boot/grub/grubenv list | grep -Fx "next_entry=$menu>$entry"
echo 'one_boot=selected'
'''
IDENTITY="hostname -s && uname -r && cat /proc/sys/kernel/random/boot_id"

def utc(): return datetime.now(timezone.utc).isoformat()


def state(boot,node):
    result=boot.ssh(node,IDENTITY,timeout=10)
    result.check_returncode()
    host,kernel,boot_id=result.stdout.decode().splitlines()
    if host!=node or not re.fullmatch(r"[a-z0-9.\-]+",kernel) or not re.fullmatch(r"[a-f0-9-]{36}",boot_id):
        raise RuntimeError(f"{node}: unexpected host or boot identity")
    return {"node":host,"kernel":kernel,"boot_id":boot_id}


def preflight(boot,driver):
    from bootstrap_pilot import CONTROL,WORKERS,PILOT,KUBECTL
    path=boot.out/"image-kernel-recovery.json"
    members=(CONTROL,*WORKERS); hosts=(*members,PILOT)
    note={"started_utc":utc(),"frozen_commit":COMMIT,"wrapper_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
          "kernel":KERNEL,"before":{},"after":{},"reboot_requested":[],"status":"started"}
    def save(): path.write_text(json.dumps(note,indent=2)+"\n")
    save()
    try:
        # The frozen driver already checked the four identities and individually pinned SSH host keys.
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(boot.wait,hosts))
            for node,info in zip(hosts,pool.map(lambda n:state(boot,n),hosts)):
                note["before"][node]=info
        save()
        def stage(node):
            output=boot.record(node+"-image-kernel-package-and-grub",boot.ssh(
                node,"sudo -n bash -s -- "+node,body=PREPARE,timeout=360))
            expected="one_boot="+("not_needed" if note["before"][node]["kernel"]==KERNEL else "selected")
            if expected not in output.splitlines():
                raise RuntimeError(f"{node}: kernel package or one-boot selection unconfirmed")
            return expected=="one_boot=selected"
        with ThreadPoolExecutor(max_workers=3) as pool:
            restart=[node for node,needed in zip(members,pool.map(stage,members)) if needed]
        note["reboot_requested"]=restart; save()
        for node in restart:
            # SSH can close before the no-block command replies. The changed boot ID is decisive.
            try: result=boot.ssh(node,"sudo -n systemctl reboot --no-block",timeout=10)
            except subprocess.TimeoutExpired: continue
            if result.returncode not in (0,255):
                raise RuntimeError(f"{node}: one-boot reboot request returned {result.returncode}")
        deadline=time.monotonic()+300
        tries=[]
        while time.monotonic()<deadline:
            round_state={}
            def fetch(node):
                try: return state(boot,node)
                except (subprocess.SubprocessError,ValueError): return None
            with ThreadPoolExecutor(max_workers=4) as pool:
                for node,info in zip(hosts,pool.map(fetch,hosts)):
                    if info: round_state[node]=info
            note["after"]=round_state
            hosts_ok=(set(round_state)==set(hosts)
                      and all(round_state[n]["kernel"]==KERNEL for n in members)
                      and all((round_state[n]["boot_id"]!=note["before"][n]["boot_id"])==(n in restart) for n in hosts))
            api_ready=False
            if hosts_ok:
                try:
                    query=boot.ssh(PILOT,f"{KUBECTL} --request-timeout=6s get nodes -o json",timeout=12)
                    if query.returncode==0:
                        nodes=json.loads(query.stdout)["items"]
                        ready={obj["metadata"]["name"] for obj in nodes if obj["status"]["nodeInfo"]["kernelVersion"]==KERNEL
                               and obj["status"]["nodeInfo"]["bootID"]==round_state.get(obj["metadata"]["name"],{}).get("boot_id")
                               and any(c["type"]=="Ready" and c["status"]=="True" for c in obj["status"]["conditions"])}
                        api_ready=ready==set(members) and len(nodes)==len(members)
                except (subprocess.TimeoutExpired,ValueError): pass
            tries.append({"utc":utc(),"hosts_ready":hosts_ok,"api_ready":api_ready})
            note["readiness"]=tries;save()
            if api_ready: break
            time.sleep(4)
        else:
            raise RuntimeError("The 3 image-kernel nodes and Kubernetes API did not converge within five minutes")
        note["status"]="ready"
    except BaseException as exc:
        note.update(status="failed",error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        note["finished_utc"]=utc();save()


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--azure-dir",required=True,type=Path)
    args,remaining=parser.parse_known_args()
    check=argparse.ArgumentParser(add_help=False,allow_abbrev=False)
    check.add_argument("--direct-series",action="store_true");check.add_argument("--first-pair",type=int)
    check.add_argument("--frozen-commit")
    flags,_=check.parse_known_args(remaining)
    if not flags.direct_series or flags.first_pair!=6 or flags.frozen_commit!=COMMIT:
        parser.error("The frozen direct release and --first-pair 6 are required")
    azure=args.azure_dir.resolve(strict=True)
    head=subprocess.check_output(["git","-C",str(azure),"rev-parse","HEAD"],text=True).strip()
    if head!=COMMIT: raise RuntimeError("Unexpected frozen driver checkout")
    sys.path.insert(0,str(azure))
    import reference_resources_session as driver
    original=driver.wait_for_nodes
    def before_first(boot,kernel,control_kernel,*,label="qualification-nodes"):
        if (kernel,control_kernel,label)!=(KERNEL,KERNEL,"qualification-before-archive-nodes"):
            raise RuntimeError("Unexpected frozen initial readiness gate")
        # Restore the original function before any remote work. All subsequent gates remain its own.
        driver.wait_for_nodes=original
        preflight(boot,driver)
        return original(boot,kernel,control_kernel,label=label)
    driver.wait_for_nodes=before_first
    sys.argv=[str(azure/"reference_resources_session.py"),*remaining]
    driver.main()


if __name__=="__main__": main()
