"""One private queue slot for an explicitly reviewed QCPU commit. Linux only."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

CHECKPOINT = Path(__file__).resolve().parents[1] / "checkpoint.sh"
SOFT, HARD = 50*60, 60*60


def sync_dir(root):
    fd = os.open(root, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def store_once(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.link(f.name, path)
        finally:
            os.unlink(f.name)
    sync_dir(path.parent)


def valid_sha(s):
    if not re.fullmatch("[0-9a-f]{40}", s):
        raise ValueError("Expected a complete Git commit ID")
    return s


def enqueue(root, base, sha):
    pair = [valid_sha(base), valid_sha(sha)]
    if base == sha:
        raise ValueError("No change")
    store_once(root/"ready", json.dumps(pair).encode())


def last(root):
    stamp, sha, count = (root/"confirmed").read_text().splitlines()[-1].split()
    if int(count) <= 0 or not (root/(valid_sha(sha)+".verified")).is_file():
        raise ValueError("Incomplete publication receipt")
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp(), sha


def status(age):
    if age < -2:
        raise ValueError("Clock moved backwards")
    return "overdue" if age >= HARD else "due" if age >= SOFT else "waiting"


def step(root, now):
    ready = root/"ready"
    if not ready.exists():
        stamp, _ = last(root)
        state = status(now-stamp)
        if state != "waiting":
            alert = root/"hold"
            if not alert.exists():
                store_once(alert, b"No sealed checkpoint at the 50-minute gate. Pause new blocks.\n")
        return state
    base, sha = map(valid_sha, json.loads(ready.read_bytes()))
    # A previous push may have succeeded immediately before a process failure.
    # checkpoint.sh rechecks the remote and will only push on an exact parent.
    lines = (root/"confirmed").read_text().splitlines()
    stamp, prior, _ = lines[-1].split()
    if prior not in (base, sha):
        raise ValueError("Queue and last confirmation disagree")
    if prior == base:
        last(root)
    previous = next(row for row in reversed(lines) if row.split()[1] == base)
    start = datetime.fromisoformat(previous.split()[0].replace("Z", "+00:00")).timestamp()
    status(now-start)
    sp.run(["bash", CHECKPOINT, base, sha, root], check=True, timeout=540)
    end, actual = last(root)
    if actual != sha or end < start or end > time.time()+2:
        raise ValueError("Unexpected checkpoint receipt")
    # Keep a missed deadline visible even if subsequent delivery succeeds.
    if max(end-start, now-end) >= HARD and not (root/"hold").exists():
        store_once(root/"hold", b"Confirmed publication interval reached 60 minutes. Pause new blocks.\n")
    ready.unlink()
    sync_dir(root)
    return "published"


def serve(root, once=False):
    with (root/"dispatch.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            try:
                result = step(root, time.time())
            except (sp.CalledProcessError, sp.TimeoutExpired, ValueError, OSError, StopIteration) as error:
                if not (root/"hold").exists():
                    store_once(root/"hold", b"Delivery failed. Inspect the pending checkpoint.\n")
                if not once and (isinstance(error, sp.TimeoutExpired) or
                                 isinstance(error, sp.CalledProcessError) and error.returncode == 75):
                    print("Publication on hold. Retaining queued commit for retry.", file=sys.stderr, flush=True)
                    time.sleep(60)
                    continue
                raise
            if result != "waiting" or once:
                print(datetime.now(timezone.utc).isoformat(), result, flush=True)
            if once:
                return
            time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("state", type=Path)
    sub = parser.add_subparsers(dest="action", required=True)
    queue = sub.add_parser("queue")
    queue.add_argument("parent")
    queue.add_argument("commit")
    sub.add_parser("once")
    sub.add_parser("serve")
    args = parser.parse_args()
    os.umask(0o077)
    root = args.state.resolve(strict=True)
    if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        sys.exit("State must be a private, owner-only directory")
    if args.action == "queue":
        enqueue(root, args.parent, args.commit)
    else:
        serve(root, args.action == "once")
        if (root/"hold").exists():
            sys.exit("Publication hold. Inspect state before starting another block.")


if __name__ == "__main__":
    main()
