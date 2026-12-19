"""Overlap read-only file verification with the two independent device probes."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import uuid


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def wire(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def scope(c):
    vm = uuid.UUID((c.STATE / (c.GPU + "-vmid")).read_text().strip())
    code = (c.s / "assets/r214_payload.py").read_bytes()
    return hashlib.sha256(vm.bytes + code).hexdigest()


def read_prior(path):
    """The cache lives outside the VM in the supervisor's private directory."""
    try:
        with open(path, "rb", opener=lambda name, flags:os.open(name, flags | os.O_NOFOLLOW)) as src:
            meta = os.fstat(src.fileno())
            if not (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                    meta.st_uid == os.geteuid() and not meta.st_mode & 0o077 and meta.st_size <= 65536):
                return {}
            obj = json.load(src)
            return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}


def remember(path, row):
    body = wire(row)
    need(len(body) <= 65536, "unexpected payload cache size")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(body)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def scan(c, key):
    prior = read_prior(c.STATE / ("r214-measured-" + key + ".json"))
    # Read files only. No cluster calls, mount, workload, or GPU context.
    command = ("cd " + c.path + "; sha256sum --quiet -c assets.sha256; "
               "timeout -k 3s 360s python3 -IB r214_payload.py scan")
    raw = c.sh(command, raw=wire(dict(scope=key, prior=prior)),
               timeout=370, label="payload-scan")
    data = json.loads(raw)
    need(re.fullmatch("[0-9a-f]{64}", data["sha256"]) and
         set(data["receipt"]) == {"key", "measured"} and
         set(data["metrics"]) == {"elapsed_ms", "hits", "bytes_reused", "files_hashed"} and
         all(type(x) is int and x >= 0 for x in data["metrics"].values()), "invalid scan result")
    return data


def prepare(c, a, owner, *, margin, clocks, diagnostics, check_controller):
    """Only non-application device diagnostics can overlap. Switch is a strict barrier."""
    owner.guard("cache")
    margin(c, 1800)
    key = scope(c)
    pool = ThreadPoolExecutor(max_workers=1)
    pending = pool.submit(scan, c, key)
    c.note("payload-scan-start")
    try:
        for stage in ("opened", "identify", "grant", "withhold"):
            owner.guard(stage)
            margin(c, 1800)
            if pending.done():
                pending.result()
            c.note("stage", stage=stage)
            owner.step(stage)
            if stage == "opened":
                clocks(c, a, "before")
        owner.guard("cache")
        margin(c, 1800)
        c.note("stage", stage="cache")
        start = time.monotonic()
        while not pending.done():
            try:
                pending.result(timeout=10)
            except TimeoutError:
                if pending.done():
                    break
                owner.guard("cache")
                margin(c, 1800)
                a.progress()
        result = pending.result()
        owner.guard("cache")
        margin(c, 1800)
        c.write("payload-confirm.json", dict(scope=key, sha256=result["sha256"]))
        c.note("payload-scan-ready", wait_ms=round((time.monotonic()-start)*1000), **result["metrics"])
        owner.step("cache")
        check_controller(c.s, c.local(c.d/"host-cache"), c.s/"workload.json")
        # Commit only after the guest rechecked its inventory and the host verified the profile.
        if result["receipt"]["measured"]:
            remember(c.STATE / ("r214-measured-" + key + ".json"), result["receipt"])
    finally:
        # A failed device check must never leave the supervisor waiting on disk I/O.
        pending.cancel()
        pool.shutdown(wait=False, cancel_futures=True)
    owner.guard("switch")
    margin(c, 1800)
    diagnostics(c, a)
    clocks(c, a, "qualified")
    c.note("stage", stage="switch")
    owner.step("switch")
    check_controller(c.s, c.local(c.d/"guest-identity"), c.s/"workload.json")
