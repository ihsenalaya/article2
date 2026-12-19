"""Recognize the archived systemd-tmpfiles bootstrap and restore N10 trust.

Only SHA-256 digests of the exact archived *files* are recorded. The accepted
runtime pin always ends up byte-identical to the independently pinned N10
ConfigMap. A3 is recognized solely as a boot artifact, never as authorization
for a workload. No configuration file or persistent key is changed.
"""
import hashlib
import os
from pathlib import Path
import re
import stat

RULE_SHA = "765fe02a2baafa1e92f54fa78098105c092033f514e24f454bf1b71a778172fe"
A3_SHA = "4eb14fbf12aecc7b009ca9fa1e853dd111bf14460bdc2da1d9a0a9cd4eacd130"
N10_SHA = "d9ee56be7f77586468dcc977b376f3c0d606057fc9cba68f28559f828f2f6247"
PIN = Path("/run/rg-h0-agent/decision.pub")
SOURCE = Path("/var/lib/runtimeguard-h0/act3/decision.pub")
CONFIGS = tuple(Path(d) / "tmpfiles.d/rg-h0-agent.conf"
                for d in ("/etc", "/run", "/usr/local/lib", "/usr/lib"))


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def key(raw):
    need(re.fullmatch(rb"[0-9a-f]{64}", raw), "noncanonical public anchor")
    return raw


class Host:
    """Open known regular files through trusted, non-writable directories."""

    def __init__(self, root=Path("/"), uid=0):
        self.root = root
        self.uid = uid

    def path(self, file):
        return self.root / file.relative_to("/")

    def _stat(self, file):
        need(file in (PIN, SOURCE, *CONFIGS), "unlisted boot path")
        path = self.path(file)
        for parent in (self.root, *(self.root / p.relative_to("/") for p in reversed(file.parents[:-1]))):
            m = parent.lstat()
            need(stat.S_ISDIR(m.st_mode) and m.st_uid == self.uid and
                 not m.st_mode & 0o022, "unsafe public anchor directory")
        return path, path.lstat()

    @staticmethod
    def _metadata(file, first):
        return dict(path=str(file), size=first.st_size, mode=stat.S_IMODE(first.st_mode),
                    uid=first.st_uid, dev=first.st_dev, inode=first.st_ino, ctime_ns=first.st_ctime_ns,
                    links=first.st_nlink, regular=stat.S_ISREG(first.st_mode))

    def _bounded(self, file, path, first):
        mode = stat.S_IMODE(first.st_mode)
        need(stat.S_ISREG(first.st_mode) and first.st_uid == self.uid and first.st_nlink == 1
             and mode in (0o600, 0o644, 0o640) and 0 < first.st_size <= 1024, "unsafe boot file")

        def identity(m):
            return m.st_dev, m.st_ino, m.st_ctime_ns, m.st_size

        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            need(identity(os.fstat(fd)) == identity(first), "boot file replaced")
            raw = os.read(fd, 1025)
            after = os.fstat(fd)
        finally:
            os.close(fd)
        need(identity(first) == identity(after) == identity(path.lstat())
             and len(raw) == first.st_size, "concurrent boot file change")
        return raw

    def observe(self):
        """Diagnostics only. Never return bytes, targets of links or exception text."""
        rows = []
        for file in (PIN, SOURCE, *CONFIGS):
            row = dict(path=str(file))
            try:
                path, first = self._stat(file)
                row.update(self._metadata(file, first))
                data = self._bounded(file, path, first)
                row.update(status="observed", sha256=sha(data))
            except FileNotFoundError:
                row["status"] = "missing"
            except (OSError, RuntimeError) as exc:
                row.update(status="unreadable", error=type(exc).__name__)
            rows.append(row)
        return rows

    def read(self, file):
        path, first = self._stat(file)
        need(file in CONFIGS or stat.S_IMODE(first.st_mode) == 0o600, "unsafe public pin mode")
        raw = self._bounded(file, path, first)
        return raw, dict(self._metadata(file, first), sha256=sha(raw))

    def inspect(self, expected):
        """Accept only the exact N10 anchor or an independently traced A3 copy."""
        need(sha(key(expected)) == N10_SHA, "wrong N10 anchor")
        current, meta = self.read(PIN)
        result = dict(pin=meta, expected_sha256=N10_SHA)
        if key(current) == expected:
            return dict(result, source="n10")
        need(sha(current) == A3_SHA, "foreign boot anchor")
        candidates = [p for p in CONFIGS if os.path.lexists(self.path(p))]
        need(len(candidates) == 1 and candidates[0] in (CONFIGS[0], CONFIGS[3]), "ambiguous tmpfiles origin")
        rule, config = self.read(candidates[0])
        source, origin = self.read(SOURCE)
        need(sha(rule) == RULE_SHA and source == current
             and (origin["dev"], origin["inode"]) != (meta["dev"], meta["inode"]),
             "unverified tmpfiles origin")
        return dict(result, source="h0-a3-tmpfiles", rule=config, origin=origin)

    def reconcile(self, previous, expected, atomic):
        # Called with the controller lock held, the rollback armed, and both
        # N10 ConfigMaps and all idle checks freshly verified by the caller.
        live = self.inspect(expected)
        if live != previous:
            # A crash can happen after replacement but before the receipt.
            need(previous["source"] == "h0-a3-tmpfiles" and live["source"] == "n10"
                 and previous["expected_sha256"] == N10_SHA, "boot anchor changed")
        if live["source"] == "h0-a3-tmpfiles":
            atomic(self.path(PIN), expected)
        ready = self.inspect(expected)
        need(ready["source"] == "n10", "N10 readback failed")
        return ready

    def select(self, baseline, owner, wanted, atomic):
        need(sha(key(baseline)) == N10_SHA and sha(key(owner)) not in (N10_SHA, A3_SHA)
             and wanted in (baseline, owner), "invalid controller anchors")
        current, _ = self.read(PIN)
        need(current in (baseline, owner), "unexpected active anchor")
        if current != wanted:
            atomic(self.path(PIN), wanted)
        need(self.read(PIN)[0] == wanted, "controller anchor readback failed")
