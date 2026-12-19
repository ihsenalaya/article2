import unittest
from unittest.mock import Mock
from boot_view import checked_statuses, first_view, MissingPowerState


class Clock:
    def __init__(self):
        self.t = 0

    def monotonic(self):
        return self.t

    def sleep(self, interval):
        self.t += interval


class Start(unittest.TestCase):
    def setUp(self):
        self.guard, self.log = Mock(), Mock()
        self.clock = Clock()
        self.good = [{"code": "PowerState/starting"}]

    def read(self, fetch):
        return first_view(fetch, self.guard, self.log, self.clock)

    def test_interrupted_reads(self):
        stream = iter([[], [], self.good])
        fetch = Mock(side_effect=lambda key: checked_statuses(next(stream)))
        self.assertEqual(self.read(fetch), self.good)
        self.assertEqual([x.args for x in fetch.call_args_list], [("view",)] * 3)
        self.assertEqual(self.log.call_count, 2)
        self.assertEqual(self.guard.call_count, 4)

    def test_missing_is_bounded(self):
        f = Mock(side_effect=MissingPowerState)
        with self.assertRaises(MissingPowerState):
            self.read(f)
        self.assertEqual(f.call_count, 8)

    def test_ambiguous_never_retried(self):
        for rows in (self.good * 2, [{"code": "PowerState/unknown"}]):
            f = Mock(side_effect=lambda _: checked_statuses(rows))
            with self.assertRaises(ValueError):
                self.read(f)
            self.assertEqual(f.call_count, 1)

    def test_refuse_other_errors(self):
        for cause in (AssertionError, KeyError, RuntimeError, TimeoutError):
            f = Mock(side_effect=cause)
            with self.assertRaises(cause):
                self.read(f)
            self.assertEqual(f.call_count, 1)

    def test_no_retry_after_owner_loss(self):
        self.guard.side_effect = [None, RuntimeError("no owner")]
        f = Mock(side_effect=MissingPowerState)
        with self.assertRaises(RuntimeError):
            self.read(f)
        self.assertEqual(f.call_count, 1)

    def test_expired_before_second_fetch(self):
        def slow(_):
            self.clock.sleep(35)
            raise MissingPowerState
        f = Mock(side_effect=slow)
        with self.assertRaises(TimeoutError):
            self.read(f)
        self.assertEqual(f.call_count, 1)

    def test_after_read(self):
        self.guard.side_effect = [None, RuntimeError("stop")]
        with self.assertRaises(RuntimeError):
            self.read(Mock(return_value=self.good))

    def test_expired_result(self):
        def stale(_):
            self.clock.sleep(80)
            return self.good
        with self.assertRaises(TimeoutError):
            self.read(stale)

    def test_all_states_explicit(self):
        for s in ("starting", "running", "deallocated", "deallocating", "stopped", "stopping"):
            row = [{"code": "PowerState/" + s}]
            self.assertEqual(checked_statuses(row), row)


if __name__ == "__main__":
    unittest.main()
