"""Verify the publication and run each synthetic suite in an isolated interpreter."""
from pathlib import Path
import hashlib
import re
import subprocess
import sys
import json

root = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("Enable assertions")
for line in (root/"SHA256SUMS").read_text(encoding="ascii").splitlines():
    digest, filename = line.split("  ", 1)
    item = root/filename
    if not item.resolve().is_relative_to(root) or item.is_symlink() or hashlib.sha256(item.read_bytes()).hexdigest() != digest:
        raise SystemExit("File integrity error in "+filename)
total = 0
for name, count in (("kernel/test_adapter.py", 9), ("kbs/test_adapter.py", 17),
                    ("test_stage_network.py", 9), ("test_staged_integration.py", 4)):
    proc = subprocess.run([sys.executable, "-B", str(root/name)], cwd=root,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=100)
    output = proc.stdout.decode(errors="replace")
    if (proc.returncode or re.findall(r"Ran ([0-9]+) tests", output) != [str(count)]
            or "skipped=" in output or "OK" not in output):
        raise SystemExit(output)
    print(name, count, flush=True)
    total += count
print(json.dumps(dict(offline_tests=total, hardware_trials=0), sort_keys=True))
