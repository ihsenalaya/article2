"""Public replay with a previously collected baseline. No live operations."""
from pathlib import Path
import unittest
from dispatch import dispatch,derive
root=Path(__file__).resolve().parents[2]/'S00-R4-20261216-B'

class Dispatch(unittest.TestCase):
    def test_registered_clock_rule(self):
        self.assertEqual(dispatch(root,'disappearance')['next_ms'],582)
        p=dispatch(root,'retry')
        self.assertEqual(p['worker_delta_ns'],1136699379)
        self.assertEqual(p['next_ms'],264)
        q=derive(root/'challenges'/'retry')
        self.assertLess(abs(q['worker_delta_ns']/1e6-p['target_ms']),5)
    def test_no_formal_use(self):
        for v in ['S1','S2','SR4-001']:
            with self.assertRaises(ValueError):dispatch(root,v)
