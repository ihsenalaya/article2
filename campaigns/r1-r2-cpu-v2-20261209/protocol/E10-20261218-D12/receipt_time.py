"""D9 live receipt timing. This module cannot authorize a report or alter verifier time."""
import calendar
from contextlib import contextmanager
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import time
import uuid

SECOND = 1_000_000_000
WAIT_LIMIT_NS = 1_100_000_000


def _unique(items):
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("duplicate report field")
    return data


def _issued_ns(raw):
    stamp = json.loads(raw, object_pairs_hook=_unique)["status"]["signature"]["issuedAt"]
    if not isinstance(stamp, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})", stamp):
        raise ValueError("invalid report issue time")
    parsed = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return calendar.timegm(parsed.utctimetuple()) * SECOND


def _sample():
    return dict(mono_ns=time.monotonic_ns(), utc_ns=time.time_ns())


def _archive(report, row):
    # Repeated live checks of the same top report get distinct sidecars.
    path = report.with_name(report.name + "." + uuid.uuid4().hex + ".timing")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write((json.dumps(row, sort_keys=True) + "\n").encode())
        stream.flush()
        os.fsync(stream.fileno())
    if os.name == "posix":
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _unchanged(report, expected):
    if report.is_symlink() or hashlib.sha256(report.read_bytes()).hexdigest() != expected:
        raise ValueError("published report changed")


@contextmanager
def observation(report, historical_time=None):
    """Call the external verifier once inside this context, then record its actual result."""
    if historical_time is not None:
        yield lambda result: None
        return
    path = Path(report)
    if path.is_symlink() or not path.is_file():
        raise ValueError("unavailable report")
    raw = path.read_bytes()
    start = _sample()
    row = dict(schema="D9-receipt-time/v1", sha256=hashlib.sha256(raw).hexdigest(),
               observed=start, phase="read-time")
    try:
        # The field is untrusted until the ordinary signature check succeeds.
        issued = row["issued_ns"] = _issued_ns(raw)
        lead = row["lead_ns"] = issued - start["utc_ns"]
        if lead > SECOND:
            row["phase"] = "clock-lead"
            raise ValueError("report ahead by more than one second")
        row["phase"] = "wait"
        limit = start["mono_ns"] + WAIT_LIMIT_NS
        sample = start
        while sample["utc_ns"] < issued:
            remaining = limit - sample["mono_ns"]
            if remaining <= 0:
                raise TimeoutError("report issue time not reached")
            delay = min(remaining, 20_000_000, max(1_000_000, issued - sample["utc_ns"]))
            time.sleep(delay / SECOND)
            sample = _sample()
        _unchanged(path, row["sha256"])
        launch = row["before_verifier"] = _sample()
        if launch["mono_ns"] >= limit or launch["utc_ns"] < issued:
            raise TimeoutError("report time not stable within the wait limit")
        row["phase"] = "verify"

        def record(result):
            if row["phase"] != "verify":
                raise ValueError("duplicate verifier outcome")
            row["returned"] = _sample()
            row["valid"] = result.get("valid") is True
            row["failed_checks"] = [
                name if isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", name) else "unknown"
                for check in result.get("checks", []) if check.get("passed") is not True
                for name in [check.get("name")]
            ]
            row["phase"] = "returned"

        yield record
        if row["phase"] != "returned":
            raise ValueError("no verifier outcome")
        row["phase"] = "recheck"
        _unchanged(path, row["sha256"])
        row["phase"] = "finished"
    finally:
        row["end"] = _sample()
        _archive(path, row)

