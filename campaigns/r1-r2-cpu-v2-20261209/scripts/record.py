#!/usr/bin/env python3
"""Record an explicitly selected, non-secret command; never record credentials."""
import argparse
import datetime
import json
from pathlib import Path
import subprocess
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--out", type=Path, required=True)
p.add_argument("--timeout", type=float, default=600)
p.add_argument("command", nargs=argparse.REMAINDER)
a = p.parse_args()
command = a.command[1:] if a.command[:1] == ["--"] else a.command
if not command:
    p.error("a command is required")
if a.out.exists():
    p.error("refusing to overwrite an existing attempt")
a.out.parent.mkdir(parents=True, exist_ok=True)
started = datetime.datetime.now(datetime.timezone.utc).isoformat()
t0 = time.monotonic_ns()
try:
    r = subprocess.run(command, capture_output=True, timeout=a.timeout)
    stdout, stderr, status = r.stdout, r.stderr, r.returncode
except subprocess.TimeoutExpired as e:
    stdout, stderr, status = e.stdout or b"", e.stderr or b"", "timeout"
except OSError as e:
    stdout, stderr, status = b"", str(e).encode(), "launch_error"
record = dict(command=command, started_at=started,
              finished_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              elapsed_ns=time.monotonic_ns()-t0, exit_status=status,
              stdout=stdout.decode(errors="replace"), stderr=stderr.decode(errors="replace"))
a.out.write_text(json.dumps(record, indent=2)+"\n")
print(json.dumps(record, indent=2))
raise SystemExit(0 if status == 0 else 1)
