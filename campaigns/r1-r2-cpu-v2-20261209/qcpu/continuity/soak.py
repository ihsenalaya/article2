"""Bounded one-hour QCPU writer exercise. Run only from a dedicated clean clone."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
Q = HERE.parent
REPO = Q.parents[2]
BRANCH = "revision/r1-r2-cpu-v2-20261209"
DISPATCH = Q/"recovery/dispatch.py"
NS = 10**9


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


def git(*args):
    return sp.check_output(["git", *args], cwd=REPO, timeout=60, text=True).strip()


def manifest():
    rows = []
    for path in sorted(Q.rglob("*"), key=lambda p:p.relative_to(Q).as_posix().encode()):
        check(not path.is_symlink(), "Unexpected symlink")
        if path.is_file() and path != Q/"SHA256SUMS":
            h = hashlib.sha256(path.read_bytes()).hexdigest()
            rows.append(h+"  ./"+path.relative_to(Q).as_posix()+"\n")
    return "".join(rows)


def run(state, initial):
    def ready(sha):
        check(git("branch","--show-current") == BRANCH and git("rev-parse","HEAD") == sha, "Branch")
        check(not git("status","--porcelain"), "Unexpected change")
        check(not (state/"hold").exists() and not (state/"ready").exists(), "Delivery not ready")
        check((state/(sha+".verified")).is_file(), "Missing receipt")
        check((state/"confirmed").read_text().splitlines()[-1].split()[1] == sha, "Wrong receipt")
        check(manifest() == (Q/"SHA256SUMS").read_text(), "Manifest")

    ready(initial)
    base = initial
    journal = state/(initial+".minute-log")
    with journal.open("x") as log, sp.Popen([sys.executable, "-B", DISPATCH, state, "serve"], cwd=REPO) as worker:
        try:
            start = time.monotonic_ns()
            batch = []
            for i in range(61):
                due = start+i*60*NS
                time.sleep(max(0, (due-time.monotonic_ns())/NS))
                stamp = time.monotonic_ns()
                check(worker.poll() is None and not (state/"hold").exists(), "Dispatcher stopped")
                row = dict(minute=i, utc_ns=time.time_ns(), elapsed_ns=stamp-start)
                line = json.dumps(row)+"\n"
                log.write(line)
                log.flush()
                os.fsync(log.fileno())
                check(0 <= stamp-due < 60*NS, "Missed sample")
                batch.append(line)
                if i not in (20,40,60):
                    continue
                ready(base)
                path = HERE/f"minute-{i}.jsonl"
                with path.open("x") as f:
                    f.writelines(batch)
                (Q/"SHA256SUMS").write_text(manifest())
                files = [str(path), str(Q/"SHA256SUMS")]
                git("add", "--", *files)
                git("diff","--cached","--check")
                git("commit","-qm",f"Seal QCPU clock samples through minute {i}", "--", *files)
                sha = git("rev-parse","HEAD")
                check(git("rev-parse","HEAD^") == base, "Unexpected ancestry")
                sp.run([sys.executable, "-B", DISPATCH, state, "queue", base, sha], check=True)
                until = time.monotonic()+480
                while (state/"ready").exists():
                    check(worker.poll() is None and time.monotonic()<until, "Unconfirmed delivery")
                    time.sleep(1)
                ready(sha)
                print("confirmed", i, sha, flush=True)
                base = sha
                batch = []
        finally:
            if worker.poll() is None:
                worker.terminate()
                worker.wait(timeout=15)


if __name__ == "__main__":
    os.umask(0o077)
    directory = Path(sys.argv[1]).resolve(strict=True)
    with (directory/"soak.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(directory, sys.argv[2])
