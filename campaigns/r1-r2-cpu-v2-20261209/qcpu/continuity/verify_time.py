"""Check monotonic samples, archived manifests, ancestry and publication receipts."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import tarfile
import io


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SCOPE = HERE.parent.relative_to(REPO).as_posix()
START = "ac56f19ecdfe39f234337adcd2bccee9ce38e98c"
NS = 10**9


def check(ok, label):
    if not ok:
        raise ValueError(label)


def git(*args):
    return sp.check_output(["git", *args], cwd=REPO)


def verify_samples(rows):
    check([r["minute"] for r in rows] == list(range(61)), "Missing or duplicate minute")
    elapsed = [r["elapsed_ns"] for r in rows]
    utc = [r["utc_ns"] for r in rows]
    check(all(0 <= t - i*60*NS < 60*NS for i,t in enumerate(elapsed)), "Missed interval")
    check(elapsed[-1] >= 3600 * NS, "Short session")
    check(all(a < b for a,b in zip(utc, utc[1:])), "Non-monotonic UTC")
    return dict(observations=len(rows), elapsed_ns=elapsed[-1], utc_span_ns=utc[-1]-utc[0],
                max_scheduling_delay_ns=max(t-i*60*NS for i,t in enumerate(elapsed)),
                max_clock_divergence_ns=max(abs(t-elapsed[0]-u+utc[0]) for t,u in zip(elapsed,utc)))


def archive(sha, count):
    payload = git("archive", "--format=tar", sha, SCOPE)
    with tarfile.open(fileobj=io.BytesIO(payload)) as tree:
        files = {m.name[len(SCOPE)+1:]:tree.extractfile(m).read() for m in tree if m.isfile()}
    manifest = files.pop("SHA256SUMS")
    wanted = "".join(hashlib.sha256(files[f]).hexdigest()+"  ./"+f+"\n" for f in sorted(files))
    check(len(files) == count and wanted.encode() == manifest, "Checkpoint inventory")
    return files


def verify_intervals(times):
    intervals = [b-a for a,b in zip(times,times[1:])]
    check(len(intervals) == 3 and all(0 < delta < 3000 for delta in intervals), "Delivery interval")
    return intervals


def verify():
    lines = (HERE/"confirmed.txt").read_text().splitlines()
    check(len(lines)==4, "Four receipts required")
    times = []
    sizes = []
    rows = []
    previous = None
    files = None
    for limit, line in zip((0,20,40,60), lines):
        stamp, sha, n = line.split()
        timestamp = int(datetime.strptime(stamp,"%Y-%m-%dT%H:%M:%S%z").timestamp())
        times.append(timestamp)
        sizes.append(int(n))
        check(len(sha)==40 and all(c in "0123456789abcdef" for c in sha), "Commit ID")
        current = archive(sha, int(n))
        if previous is None:
            check(sha == START, "Unrecognized protocol")
        else:
            check(git("show","-s","--format=%P",sha).decode().strip() == previous, "Broken ancestry")
            name = f"continuity/minute-{limit}.jsonl"
            batch = (HERE.parent/name).read_bytes()
            check(name not in files and current == {**files,name:batch}, "Unexpected checkpoint delta")
            check(batch.endswith(b"\n"), "Unterminated sample file")
            rows.extend(map(json.loads,batch.splitlines()))
            check(len(rows)==limit+1 and rows[-1]["utc_ns"] < (timestamp+1)*NS, "Batch timing")
        files = current
        previous = sha
    check(rows[0]["utc_ns"] >= times[0]*NS, "Samples precede initial receipt")
    git("merge-base","--is-ancestor",previous,"HEAD")
    return dict(samples=verify_samples(rows), receipt_intervals_s=verify_intervals(times),
                manifest_counts=sizes, remote_receipts=len(times), formal_repetitions=0)


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
