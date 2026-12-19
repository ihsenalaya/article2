"""Reversible kubelet configuration for the E9 population and placement trials."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/var/lib/kubelet/config.yaml")
ROOT = Path("/opt/rg-s")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def render(raw, limit):
    if limit not in (110, 250):
        raise ValueError("unapproved capacity")
    text = raw.decode("utf8")
    keys = re.findall(r"(?m)^[ \t]*[\"']?maxPods[\"']?\s*:", text)
    if not keys:
        if not re.search(r"(?m)^kind: KubeletConfiguration\s*$", text):
            raise ValueError("unexpected kubelet configuration")
        return (text.rstrip("\n") + "\nmaxPods: %d\n" % limit).encode()
    if keys != ["maxPods:"]:
        raise ValueError("ambiguous maxPods setting")
    replaced, count = re.subn(r"(?m)^maxPods:[ \t]*[0-9]+([ \t]*(?:#.*)?)$",
                              r"maxPods: %d\1" % limit, text)
    if count != 1:
        raise ValueError("unexpected maxPods setting")
    return replaced.encode()


def restart():
    subprocess.run(["systemctl", "restart", "kubelet"], check=True, timeout=60)
    subprocess.run(["systemctl", "is-active", "--quiet", "kubelet"], check=True, timeout=15)


def replace(raw, expected):
    with tempfile.NamedTemporaryFile(dir=CONFIG.parent, delete=False) as handle:
        temp = Path(handle.name)
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        shutil.copystat(CONFIG, temp)
        os.chown(temp, CONFIG.stat().st_uid, CONFIG.stat().st_gid)
        if CONFIG.read_bytes() != expected:
            raise RuntimeError("configuration changed")
        os.replace(temp, CONFIG)
    finally:
        temp.unlink(missing_ok=True)


def apply(host, owner, desired, initial, initial_digest):
    if host not in ("runtimeguard-worker-a", "runtimeguard-worker-b") or socket.gethostname() != host:
        raise ValueError("wrong worker")
    if os.geteuid() or (ROOT / "owner").read_text().strip() != owner:
        raise PermissionError("not enrolled")
    if CONFIG.is_symlink() or CONFIG.stat().st_uid:
        raise ValueError("unexpected kubelet configuration ownership")
    saved = ROOT / "initial-kubelet.yaml"
    before = CONFIG.read_bytes()
    if not saved.exists():
        if digest(before) != initial_digest:
            raise RuntimeError("configuration changed before first update")
        with saved.open("xb") as handle:
            handle.write(before)
    original = saved.read_bytes()
    if digest(original) != initial_digest:
        raise RuntimeError("backup mismatch")
    if before != original and before not in (render(original, 110), render(original, 250)):
        raise RuntimeError("unexpected kubelet configuration after setup")
    after = original if desired == initial else render(original, desired)
    if after != before:
        replace(after, before)
        try:
            restart()
        except BaseException:
            replace(before, after)
            restart()
            raise
    print(json.dumps(dict(node=host, before=digest(before), after=digest(after),
                          requested=desired, changed=after != before, mono=time.monotonic_ns())))


if __name__ == "__main__":
    apply(sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
