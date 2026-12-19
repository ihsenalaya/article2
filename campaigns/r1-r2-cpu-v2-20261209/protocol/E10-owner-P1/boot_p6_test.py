"""Synthetic status sequences. P5 exposed two errors with no retained raw codes."""
import json
from pathlib import Path
import tempfile
import unittest
import boot_p6 as b


class Clock:
    def __init__(self):
        self.t=12
        self.skew=0

    def monotonic(self):
        return self.t

    def time(self):
        return self.t+self.skew

    def sleep(self,d):
        self.t+=d


class State(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.marker=Path(d.name)/"intent"
        self.marker.write_text(json.dumps(dict(pin="test",request_tick=0,request_utc=0,at=b.stamp(0))))
        self.clock=Clock()
        self.reads=[]
        self.pulses=[]
        self.events=[]

    def pulse(self):
        self.pulses.append(self.clock.t)

    def report(self,event,attempt):
        self.events.append((event,attempt))

    def observe(self,sequence,*,guard=None):
        def fetch(kind, timeout=None):
            self.assertEqual(kind,"view")
            self.reads.append(self.clock.t)
            if timeout is not None:
                self.assertLessEqual(timeout,60-self.clock.t)
            return b.power_code(next(sequence))
        return b.first_view(fetch,guard or self.pulse,self.report,self.marker,"test",self.clock)

    def test_missing_twice_then_confirmed(self):
        # One possible explanation for the two historical errors.
        outcome=self.observe(iter([[],[{"code":"ProvisioningState/updating"}],
                                   [{"code":"PowerState/starting"}]]))
        self.assertEqual(outcome,"PowerState/starting")
        self.assertEqual(len(self.events),2)
        self.assertEqual(len(self.reads),3)
        self.assertGreaterEqual(len(self.pulses),6)

    def test_ambiguous_or_malformed(self):
        on={"code":"PowerState/running"}
        for row in ([on,on],[on,{"code":b.OFF}],[{"code":"PowerState/other"}],
                    [{"code":"unrecognized"}],[{}],None):
            self.reads.clear()
            with self.assertRaises(ValueError):
                self.observe(iter([row,[on]]))
            self.assertEqual(len(self.reads),1)

    def test_window_exhausted(self):
        with self.assertRaises(TimeoutError):
            self.observe(iter([[]]*90))
        self.assertEqual(self.clock.t,60)
        self.assertLess(max(self.reads),60)

    def test_lost_owner(self):
        def guard():
            self.pulse()
            if len(self.pulses)>1:
                raise RuntimeError("owner lost")
        with self.assertRaises(RuntimeError):
            self.observe(iter([[],[{"code":b.OFF}]]),guard=guard)
        self.assertEqual(len(self.reads),1)

    def test_wrong_pin(self):
        self.marker.write_text(self.marker.read_text().replace("test","other"))
        with self.assertRaises(ValueError):
            self.observe(iter([[],[{"code":b.OFF}]]))

    def test_clock_fault(self):
        self.clock.skew=5.1
        with self.assertRaises(ValueError):
            self.observe(iter([[],[{"code":b.OFF}]]))

    def test_stop_is_distinct_from_deallocation(self):
        status=self.observe(iter([[{"code":"PowerState/stopped"}]]))
        self.assertNotEqual(status,b.OFF)

    def test_nontransient_failure(self):
        with self.assertRaises(PermissionError):
            b.first_view(lambda _: self.fail_read(),self.pulse,self.report,self.marker,"test",self.clock)
        self.assertFalse(self.events)

    def fail_read(self):
        raise PermissionError("identity")


if __name__=="__main__":
    unittest.main()
