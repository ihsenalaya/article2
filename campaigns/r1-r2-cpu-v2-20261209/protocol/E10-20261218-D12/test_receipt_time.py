"""Offline simulations. No cloud API, no private keys, no alteration of the D8 archive."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import receipt_time as rt

# D8 report 56, public issue timestamp and local persistence timestamp only.
STAMP = "2026-12-18T17:04:06Z"
ISSUED = 1797613446 * rt.SECOND
LEAD = 26_922_200


class Clock:
    def __init__(self, lead, frozen=False):
        self.utc = ISSUED - lead
        self.elapsed = 0
        self.frozen = frozen

    def monotonic_ns(self):
        return self.elapsed

    def time_ns(self):
        return self.utc

    def sleep(self, seconds):
        delta = round(seconds * rt.SECOND)
        self.elapsed += delta
        if not self.frozen:
            self.utc += delta


class TestTiming(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "00000000000000000056.published.json"
        self.path.write_text(json.dumps({"status": {"signature": {"issuedAt": STAMP}}}))
        self.digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.calls = 0

    def sidecars(self):
        return [json.loads(p.read_bytes()) for p in self.path.parent.glob("*.timing")]

    def capture(self, clock, valid=True):
        with patch.object(rt, "time", clock):
            with rt.observation(self.path) as record:
                self.calls += 1
                self.assertGreaterEqual(clock.utc, ISSUED)
                record(dict(valid=valid, checks=[dict(name="gpu-freshness", passed=valid,
                                                       message="SENSITIVE_TEXT")]))

    def test_56_boundary(self):
        clock = Clock(LEAD)
        self.assertEqual(clock.utc // rt.SECOND - ISSUED // rt.SECOND, -1)
        self.capture(clock)
        row, = self.sidecars()
        self.assertEqual((row["lead_ns"], row["before_verifier"]["utc_ns"]), (LEAD, ISSUED))
        self.assertEqual(clock.elapsed, LEAD)
        self.assertEqual(row["sha256"], self.digest)
        self.assertEqual(self.calls, 1)
        self.assertTrue(row["valid"])
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), self.digest)

    def test_bound_and_no_wait(self):
        for lead in (rt.SECOND, 0, -1, -3 * rt.SECOND):
            clock = Clock(lead)
            self.capture(clock)
            self.assertEqual(clock.elapsed, max(0, lead))
        self.assertEqual(len(self.sidecars()), 4)

    def test_too_far(self):
        clock = Clock(rt.SECOND + 1)
        self.assertRaises(ValueError, self.capture, clock)
        self.assertEqual((self.calls, clock.elapsed), (0, 0))
        self.assertEqual(self.sidecars()[0]["phase"], "clock-lead")

    def test_stalled_clock(self):
        clock = Clock(LEAD, frozen=True)
        self.assertRaises(TimeoutError, self.capture, clock)
        self.assertEqual((self.calls, clock.elapsed), (0, rt.WAIT_LIMIT_NS))
        self.assertEqual(self.sidecars()[0]["phase"], "wait")

    def test_historical_passthrough(self):
        with rt.observation(self.path.parent / "absent", 0) as record:
            record({"valid": False})
        self.assertEqual(self.sidecars(), [])

    def test_stale_not_retried(self):
        clock = Clock(-16 * rt.SECOND)
        self.capture(clock, valid=False)
        row, = self.sidecars()
        self.assertEqual((self.calls, clock.elapsed), (1, 0))
        self.assertFalse(row["valid"])
        self.assertEqual(row["failed_checks"], ["gpu-freshness"])
        self.assertNotIn("SENSITIVE_TEXT", str(row))

    def test_verifier_failure(self):
        with patch.object(rt, "time", Clock(0)), self.assertRaises(TimeoutError):
            with rt.observation(self.path):
                raise TimeoutError("SENSITIVE_TEXT")
        row, = self.sidecars()
        self.assertEqual(row["phase"], "verify")
        self.assertNotIn("SENSITIVE_TEXT", str(row))

    def test_malformed(self):
        for raw in ['{"status":{"signature":{"issuedAt":"not UTC"}}}',
                    '{"status":0,"status":{}}',
                    '{"status":{"signature":{"issuedAt":"2026-12-18T17:04:06"}}}']:
            self.path.write_text(raw)
            self.assertRaises(ValueError, self.capture, Clock(LEAD))
        self.assertEqual(self.calls, 0)

    def test_changed_during_verification(self):
        with patch.object(rt, "time", Clock(0)), self.assertRaises(ValueError):
            with rt.observation(self.path) as record:
                self.path.write_text("{}")
                record({"valid": True})
        self.assertEqual(self.sidecars()[0]["phase"], "recheck")

    def test_no_outcome(self):
        with patch.object(rt, "time", Clock(0)), self.assertRaises(ValueError):
            with rt.observation(self.path):
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)

