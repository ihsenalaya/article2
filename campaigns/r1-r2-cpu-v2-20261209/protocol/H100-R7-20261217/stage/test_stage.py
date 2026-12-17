"""All I/O uses tiny in-memory fixtures, with fake responses only."""
import fcntl, hashlib, io, os, signal, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch
import stage as s

DATA = b"abcdefghij"
BLOB = b"abc"
WEIGHT = dict(name="weight", size=len(DATA), sha256=hashlib.sha256(DATA).hexdigest())
SMALL = dict(name="small", size=3, git_blob="f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f")


class Fake:
    def __init__(self, mode="normal"):
        self.mode = mode
        self.requests = []

    def open(self, request, timeout):
        assert request.full_url.startswith(f"https://huggingface.co/{s.NAME}/resolve/{s.REV}/")
        assert 0 < timeout <= 20
        header = request.get_header("Range")
        self.requests.append(header)
        data = BLOB if request.full_url.endswith("/small") else DATA
        if header is not None and self.mode != "missing":
            start, end = map(int, header[6:].split("-"))
            headers = {"Content-Range": f"bytes {start}-{end}/{len(data)}"}
            status = 206
            data = data[start:end+1]
        else:
            status, headers = 200, {}
        headers["Content-Length"] = str(len(data))
        if self.mode == "bad":
            headers["Content-Range"] = "bytes 1-3/10"
        if self.mode == "drop" and len(self.requests) == 1:
            data = data[:2]
        if self.mode == "empty":
            data = b""
        if self.mode == "extra":
            data += b"z"
        resp = io.BytesIO(data)
        resp.status = status
        resp.headers = headers
        resp.geturl = lambda: "https://cas-bridge.xethub.hf.co/file"
        return resp


class Check(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.clock = s.Deadline(time.time() + 60)
        self.model = self.root / "model"
        self.model.mkdir(mode=0o700)
        self.parts = self.root / ".parts"
        self.parts.mkdir(mode=0o700)
        self.part = self.parts / "weight.part"
        for p in (patch("stage.RESERVE", 0), patch("stage.WINDOW", 4), patch("stage.emit"),
                  patch("stage.build_opener", side_effect=AssertionError("network disabled"))):
            p.start()
            self.addCleanup(p.stop)

    def verify(self, fake=None, files=(WEIGHT,)):
        return s.stage(self.root, files, self.clock, fake is not None, fake)

    def test_inventory(self):
        manifest = Path(__file__).with_name("inputs.json")
        items = s.entries(manifest)
        self.assertEqual(len(items), 12)
        self.assertEqual(sum(e["size"] for e in items), 15242799511)
        self.assertEqual(sum(e["size"] for e in items if "sha256" in e), 15231271888)
        bad = self.root / "tampered.json"
        bad.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(s.Halt, "digest mismatch"):
            s.entries(bad)

    def test_windows_cache_offline(self):
        fake = Fake()
        both = (WEIGHT, SMALL)
        self.assertEqual(self.verify(fake, both), 13)
        self.assertEqual(fake.requests, ["bytes=0-3", "bytes=4-7", "bytes=8-9", None])
        self.assertEqual(self.verify(fake, both), 13)
        self.assertEqual(self.verify(files=both), 13)
        self.assertEqual(len(fake.requests), 4)
        self.assertEqual((self.model / "weight").read_bytes(), DATA)
        self.assertFalse(self.part.exists())

    def test_resume_drop(self):
        self.part.write_bytes(DATA[:3])
        fake = Fake("drop")
        with patch("stage.time.sleep"):
            self.assertEqual(self.verify(fake), 10)
        self.assertEqual(fake.requests, ["bytes=3-6", "bytes=5-8", "bytes=9-9"])

    def test_complete_partial(self):
        self.part.write_bytes(DATA)
        fake = Fake()
        self.assertEqual(self.verify(fake), 10)
        self.assertEqual(fake.requests, [])

    def test_bad_resume(self):
        self.part.write_bytes(DATA[:3])
        for mode in ("missing", "bad"):
            with self.assertRaisesRegex(s.Halt, "range"):
                self.verify(Fake(mode))
            self.assertEqual(self.part.read_bytes(), DATA[:3])

    def test_trailing_data(self):
        with self.assertRaisesRegex(s.Halt, "trailing bytes"):
            self.verify(Fake("extra"))
        self.assertFalse((self.model / "weight").exists())

    def test_retry_limit(self):
        fake = Fake("empty")
        with patch("stage.time.sleep"), self.assertRaisesRegex(s.Halt, "retry limit"):
            self.verify(fake)
        self.assertEqual(len(fake.requests), 4)

    def test_no_corrupt_promotion(self):
        self.part.write_bytes(b"bad")
        with self.assertRaisesRegex(s.Halt, "SHA-256"):
            self.verify(Fake())
        self.assertFalse((self.model / "weight").exists())
        with self.assertRaisesRegex(s.Halt, "Git blob"):
            self.verify(Fake(), [dict(SMALL, git_blob="a"*40)])
        self.assertFalse((self.model / "small").exists())

    def test_no_overwrite(self):
        final = self.model / "weight"
        for data in (b"short", b"0123456789"):
            final.write_bytes(data)
            fake = Fake()
            with self.assertRaises(s.Halt):
                self.verify(fake)
            self.assertEqual(final.read_bytes(), data)
            self.assertFalse(fake.requests)

    def test_lock(self):
        fd = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with self.assertRaisesRegex(s.Halt, "in use"):
            self.verify(Fake())

    def test_paths(self):
        with self.assertRaisesRegex(s.Halt, "offline"):
            self.verify()
        unexpected = self.model / "extra"
        unexpected.touch()
        with self.assertRaisesRegex(s.Halt, "unexpected model files"):
            self.verify(Fake())
        unexpected.unlink()
        self.part.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(s.Halt, "unsafe"):
            self.verify(Fake())
        self.part.unlink()
        original = self.root / "other"
        original.touch()
        os.link(original, self.part)
        with self.assertRaisesRegex(s.Halt, "unsafe"):
            self.verify(Fake())
        self.model.chmod(0o755)
        with self.assertRaisesRegex(s.Halt, "private"):
            self.verify(Fake())

    def test_space(self):
        with patch("stage.RESERVE", 1 << 60), self.assertRaisesRegex(s.Halt, "space"):
            self.verify(Fake())

    def test_https(self):
        for addr in ["https://huggingface.co/file", "https://cas-bridge.xethub.hf.co/file"]:
            self.assertTrue(s.permitted(addr))
        for addr in ["http://huggingface.co/file", "https://bad@huggingface.co", "https://hf.co.invalid", "https://bad.com:443", "https://a.hf.co:8888"]:
            self.assertFalse(s.permitted(addr))

    def test_deadline(self):
        with self.assertRaisesRegex(s.Halt, "expired"):
            s.Deadline(time.time() - 1)
        with patch("stage.time.time", return_value=0), patch("stage.time.clock_gettime", return_value=self.clock.limit + 1):
            with self.assertRaisesRegex(s.Halt, "expired"):
                self.verify(Fake())
        prev = signal.getsignal(signal.SIGALRM)
        try:
            with self.assertRaisesRegex(s.Halt, "expired"):
                s.Deadline(time.time() + 0.05).arm()
                time.sleep(2)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, prev)


if __name__ == "__main__":
    unittest.main()
