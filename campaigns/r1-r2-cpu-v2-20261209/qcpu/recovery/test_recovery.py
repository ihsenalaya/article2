"""Offline checks. A throwaway Git server accepts file transport only."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time
import unittest

import dispatch
import replay

HERE = Path(__file__).resolve().parent
BRANCH = "revision/r1-r2-cpu-v2-20261209"
REMOTE = "https://github.com/ihsenalaya/article2.git"
SCOPE = Path("campaigns/r1-r2-cpu-v2-20261209/qcpu")


class Recovery(unittest.TestCase):
    def test_receipts(self):
        self.assertEqual(replay.check(HERE/"run-01"), json.loads((HERE/"result.json").read_bytes()))

    def test_missing_and_duplicate_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)/"run"
            shutil.copytree(HERE/"run-01", d)
            path = d/"retrospective.jsonl"
            a, b = path.read_bytes().splitlines(keepends=True)
            for raw in (a, a+a, b+a, a+b+b, (a+b)[:-1]):
                path.write_bytes(raw)
                with self.assertRaises(RuntimeError):
                    replay.check(d)

    def test_incomplete_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)/"run"
            shutil.copytree(HERE/"run-01", d)
            path = d/"retry.jsonl"
            path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))
            with self.assertRaises(RuntimeError):
                replay.check(d)


class Schedule(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        self.state = home/"private"
        self.state.mkdir(mode=0o700)
        self.server = home/"remote.git"
        self.repo = home/"work"
        self.repo.mkdir()
        self.env = dict(PATH=os.environ["PATH"], HOME=str(home), GIT_CONFIG_NOSYSTEM="1",
                        GIT_ALLOW_PROTOCOL="file", LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
        self.git("init", "--quiet", "--bare", self.server)
        self.git("init", "--quiet", "-b", BRANCH)
        self.git("config", "user.name", "Offline Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "url."+self.server.as_uri()+".insteadOf", REMOTE)
        self.base = self.commit("first")
        self.git("push", "--quiet", self.server, "HEAD")
        (self.state/"confirmed").write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())+
                                            " "+self.base+" 1\n")
        (self.state/(self.base+".verified")).touch()
        self.sha = self.commit("second")

    def git(self, *args):
        return sp.check_output(["git", *args], cwd=self.repo, env=self.env, text=True, timeout=15).strip()

    def commit(self, label):
        d = self.repo/SCOPE
        (d/"local").mkdir(exist_ok=True, parents=True)
        data = json.dumps({"fixture":label}).encode()
        (d/"local/replay.json").write_bytes(data)
        (d/"SHA256SUMS").write_text(hashlib.sha256(data).hexdigest()+"  ./local/replay.json\n")
        self.git("add", "--", SCOPE)
        self.git("commit", "-qm", label)
        return self.git("rev-parse", "HEAD")

    def run_dispatch(self, *args, ok=True):
        p = sp.run([sys.executable, "-B", HERE/"dispatch.py", self.state, *args],
                   cwd=self.repo, env=self.env, capture_output=True, timeout=30)
        self.assertEqual(p.returncode == 0, ok, p.stderr[-500:])
        return p

    def remote(self):
        return self.git("ls-remote", REMOTE, "refs/heads/"+BRANCH).split()[0]

    def test_deadlines(self):
        origin, _ = dispatch.last(self.state)
        for age, expected in [(0,"waiting"),(2999,"waiting"),(3000,"due"),(3599,"due"),(3600,"overdue")]:
            self.assertEqual(dispatch.step(self.state, origin+age), expected)
            self.assertEqual((self.state/"hold").exists(), age >= 3000)
        self.assertEqual(self.remote(), self.base)

    def test_single_writer_and_busy_slot(self):
        self.run_dispatch("queue", self.base, self.sha)
        self.run_dispatch("queue", self.base, self.sha, ok=False)
        with (self.state/"dispatch.lock").open("a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.run_dispatch("once", ok=False)
        self.assertEqual(self.remote(), self.base)
        self.run_dispatch("once")
        self.assertEqual(self.remote(), self.sha)

    def test_automatic_delivery(self):
        self.run_dispatch("queue", self.base, self.sha)
        cmd = [sys.executable, "-B", HERE/"dispatch.py", self.state, "serve"]
        with sp.Popen(cmd, cwd=self.repo, env=self.env, start_new_session=True,
                      stdout=sp.DEVNULL, stderr=sp.PIPE) as p:
            try:
                until = time.monotonic()+15
                while (self.state/"ready").exists() and p.poll() is None and time.monotonic()<until:
                    time.sleep(.05)
                self.assertIsNone(p.poll())
                self.assertFalse((self.state/"ready").exists())
            finally:
                p.terminate()
                p.wait(timeout=10)
        self.assertEqual(self.remote(), self.sha)
        self.assertEqual(dispatch.last(self.state)[1], self.sha)
        self.assertFalse((self.state/"hold").exists())

    def test_restart_after_push(self):
        self.run_dispatch("queue", self.base, self.sha)
        self.git("push", "--quiet", self.server, "HEAD")
        (self.state/(self.sha+".pending")).write_text(self.base+" "+self.sha+"\n")
        self.run_dispatch("once")
        self.run_dispatch("once")
        self.assertEqual(len((self.state/"confirmed").read_text().splitlines()), 2)
        self.assertEqual(dispatch.last(self.state)[1], self.sha)
        self.assertFalse((self.state/(self.sha+".pending")).exists())

    def test_restart_after_confirmation(self):
        self.run_dispatch("queue", self.base, self.sha)
        self.run_dispatch("once")
        previous = (self.state/"confirmed").read_bytes()
        self.run_dispatch("queue", self.base, self.sha)
        self.run_dispatch("once")
        self.assertEqual((self.state/"confirmed").read_bytes(), previous)
        self.assertFalse((self.state/"ready").exists())

    def test_remote_advanced(self):
        self.run_dispatch("queue", self.base, self.sha)
        newer = self.commit("newer")
        self.git("push", "--quiet", self.server, "HEAD")
        self.git("switch", "--quiet", "-c", "retain-tip")
        self.git("branch", "-f", BRANCH, self.sha)
        self.git("switch", "--quiet", BRANCH)
        self.run_dispatch("once", ok=False)
        self.assertEqual(self.remote(), newer)
        for name in ("hold", "ready", self.sha+".pending"):
            self.assertTrue((self.state/name).exists())

    def test_late_publication_keeps_hold(self):
        t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time()-3605))
        (self.state/"confirmed").write_text(t+" "+self.base+" 1\n")
        self.run_dispatch("queue", self.base, self.sha)
        self.run_dispatch("once", ok=False)
        self.assertEqual(self.remote(), self.sha)
        self.assertTrue((self.state/"hold").exists())
        self.assertFalse((self.state/"ready").exists())

    def test_unlisted_file(self):
        (self.repo/SCOPE/"extra").write_text("unlisted")
        sha = self.commit("bad")
        self.run_dispatch("queue", self.sha, sha)
        self.git("push", "--quiet", self.server, self.sha+":refs/heads/"+BRANCH)
        (self.state/"confirmed").write_text((self.state/"confirmed").read_text().replace(self.base,self.sha))
        (self.state/(self.sha+".verified")).touch()
        self.run_dispatch("once", ok=False)
        self.assertEqual(self.remote(), self.sha)
        self.assertTrue((self.state/"hold").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
