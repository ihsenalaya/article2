#!/usr/bin/python3 -I
"""Local observations only. Do not use this output as an attestation or admission token."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

K3S = Path("/var/lib/rancher/k3s/agent/etc/containerd/config.toml")
BASE = Path("/opt/runtimeguard/h100")
R5 = {
    "runtime.py": "52e85ff6069f8b623751abadf12e810314d1298142c034874d9c6b34a4c169d2",
    "startup.py": "fe9acda8d08cbc21c02d2b52ad7056a523fc7851e6e6a58d36e804b6fb0c1d36",
}
ENV = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}


def read(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def command(*args):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=8,
                           env=ENV, check=False)
        return p.stdout.decode(errors="replace").strip() if p.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def digest(path, executable=False):
    """Match the R5 protected path convention. Do not follow substituted symlinks."""
    try:
        if path.resolve() != path or not path.is_file():
            return ""
        for part in (path, *path.parents):
            st = part.stat()
            if st.st_uid or st.st_mode & 0o022:
                return ""
        if executable and not os.access(path, os.X_OK):
            return ""
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, RuntimeError):
        return ""


def char_device(path):
    try:
        return stat.S_ISCHR(os.stat(path).st_mode)
    except OSError:
        return False


def inventory():
    module = read("/sys/module/nvidia/version")
    # Leave an unloaded driver untouched. No driver loaders, attestation tools or state setters.
    def smi(*args):
        return command("/usr/bin/nvidia-smi", *args) if module else ""
    gpu = smi("--query-gpu=name,driver_version,vbios_version", "--format=csv,noheader")
    rows = list(csv.reader(gpu.splitlines(), skipinitialspace=True))
    card, driver, vbios = rows[0] if len(rows) == 1 and len(rows[0]) == 3 else ("", "", "")
    cmd = read("/proc/cmdline")
    lsm = [x.strip() for x in read("/sys/kernel/security/lsm").split(",") if x.strip()]
    return dict(kernel=os.uname().release, boot_id=read("/proc/sys/kernel/random/boot_id"),
                secure_boot=command("mokutil", "--sb-state").splitlines()[:1] == ["SecureBoot enabled"],
                btf=Path("/sys/kernel/btf/vmlinux").is_file(), tpm=char_device("/dev/tpmrm0"),
                snp_interface=char_device("/dev/sev-guest"), lsm=lsm, cmdline_sha256=(
                    hashlib.sha256(cmd.encode()).hexdigest() if cmd else ""),
                cgroup2=command("stat", "-fc", "%T", "/sys/fs/cgroup") == "cgroup2fs",
                module_disk=command("modinfo", "-F", "version", "nvidia"), module_loaded=module,
                module_signer=command("modinfo", "-F", "signer", "nvidia"),
                module_taint=read("/sys/module/nvidia/taint"),
                card=card, gpu_count=len(rows), smi_driver=driver, vbios=vbios,
                cc=smi("conf-compute", "-f"), ready=smi("conf-compute", "-grs"),
                nvidia_runtime_sha256=digest(Path("/usr/bin/nvidia-container-runtime"), True),
                k3s_binary_sha256=digest(Path("/usr/local/bin/k3s"), True),
                toolkit=command("/usr/bin/nvidia-ctk", "--version").splitlines()[:1],
                rendered_sha256=digest(K3S),
                r5={key: digest(BASE/key, True) for key in R5})


def evaluate(x):
    checks = {
        "boot_observation": bool(x["kernel"] and x["boot_id"] and x["cmdline_sha256"]),
        "secure_boot": x["secure_boot"], "tpm_device": x["tpm"], "snp_interface": x["snp_interface"],
        "cgroup_v2": x["cgroup2"], "btf": x["btf"],
        "host_lsm_readable": bool(x["lsm"]), "active_bpf_lsm": "bpf" in x["lsm"],
        "single_h100_nvl": x["gpu_count"] == 1 and x["card"] == "NVIDIA H100 NVL",
        "driver_agreement": bool(x["module_loaded"]) and x["module_disk"] == x["module_loaded"] == x["smi_driver"],
        "signer_visible": bool(x["module_signer"]) and "E" not in x["module_taint"],
        "cc_on": bool(re.fullmatch(r"CC status:\s*ON", x["cc"], re.I)),
        "gpu_ready_observed": bool(re.fullmatch(r"(?:(?:Confidential Compute GPUs|GPU)\s+)?Ready\s+State\s*:\s*READY", x["ready"], re.I)),
    }
    transport = {"k3s": bool(x["k3s_binary_sha256"]), "toolkit": bool(x["toolkit"]),
                 "nvidia_runtime": bool(x["nvidia_runtime_sha256"]), "containerd": bool(x["rendered_sha256"]),
                 "r5_host_scripts": x["r5"] == R5}
    return dict(observed=x, host_review=[k for k, v in checks.items() if v is not True],
                setup_review=[k for k, v in transport.items() if v is not True],
                hardware_verified=False, may_start=False, may_release=False)


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    if sys.platform != "linux":
        raise SystemExit("Local Linux host required")
    result = evaluate(inventory())
    print(json.dumps(result, sort_keys=True, indent=2))
    raise SystemExit(2 if result["host_review"] or result["setup_review"] else 0)
