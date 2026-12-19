"""Read the E9 agent's CRI stdout, including segments rotated by kubelet.

One complete JSON line per cycle. Use the same worker's clock boundaries to
select complete cycles for a trial. The API returns all available cycles of
the enrolled Pod's original container, including those outside the trial.
"""
import gzip
import json
from pathlib import Path
import re
import sys
import time


def read_cycles(host, uid, root=Path("/var/log/pods")):
    if host not in ("runtimeguard-worker-a", "runtimeguard-worker-b"):
        raise ValueError("unexpected worker")
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
        raise ValueError("unexpected agent UID")
    name = "runtime-guard-agent-system_runtime-guard-agent-" + host[-1] + "-*_" + uid
    pod, = root.glob(name)
    if pod.is_symlink() or not pod.is_dir():
        raise ValueError("invalid CRI directory")
    dirs = [x for x in pod.iterdir() if x.is_dir() and (x / "0.log").is_file()]
    container, = dirs
    if container.is_symlink() or (container / "1.log").exists():
        raise ValueError("unexpected container or restart")
    paths = sorted(container.glob("0.log.*")) + [container / "0.log"]
    result = {}
    for file in paths:
        if file.is_symlink() or not file.is_file():
            raise FileNotFoundError("CRI segment changed")
        opener = gzip.open if file.suffix == ".gz" else open
        with opener(file, "rb") as stream:
            for line in stream:
                marker = b" stdout F E9CYCLE "
                if marker not in line or not line.endswith(b"\n"):
                    continue
                prefix, data = line.split(marker, 1)
                if b" " in prefix:
                    continue
                row = json.loads(data)
                if (set(row) != {"end_ns", "duration_ns", "api_calls"} or
                        not all(type(v) is int for v in row.values())):
                    raise ValueError("unexpected E9 cycle layout")
                key = row["end_ns"]
                previous = result.setdefault(key, data)
                if previous != data:
                    raise ValueError("conflicting cycle observations")
    if set(paths) != set(container.glob("0.log.*")) | {container / "0.log"}:
        raise FileNotFoundError("rotation during export")
    if not result:
        raise ValueError("no E9 cycles found for this agent")
    return b"".join(result[k] for k in sorted(result))


def cycles(worker, uid):
    """Retrieve raw JSONL through transport.ssh for the Pod UID in setup.json."""
    from transport import ssh
    import shlex
    if worker not in ("runtimeguard-worker-a", "runtimeguard-worker-b"):
        raise ValueError("unexpected worker")
    cmd = "sudo -n python3 -I - " + shlex.quote(worker) + " " + shlex.quote(uid)
    return ssh(worker, cmd, body=Path(__file__).read_bytes(), timeout=100)


if __name__ == "__main__":
    for attempt in range(5):
        try:
            content = read_cycles(sys.argv[1], sys.argv[2])
            break
        except (OSError, EOFError):
            if attempt == 4:
                raise
            time.sleep(0.5)
    sys.stdout.buffer.write(content)
