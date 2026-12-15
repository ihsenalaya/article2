"""Offline checks for event timing decisions."""
import unittest
from bounds import causal_window, compare, map_event, age_gate
from analyze import stats, counts, MS


class Timing(unittest.TestCase):
    def test_causality(self):
        sample = dict(status="observed")
        for i,v in enumerate([20,555555,555559,31],1):
            sample["t"+str(i)]={"monotonic_ns":v}
        self.assertEqual(causal_window(sample),(20,31))
        sample["t4"]["monotonic_ns"]=19
        self.assertIsNone(causal_window(sample))
        self.assertIsNone(causal_window(dict(status="timeout")))

    def test_surrounding_anchors(self):
        rows=[(10,(100,110),"x"),(15,(115,120),"x"),(18,(126,130),"x")]
        self.assertEqual(map_event(16,rows,"x"),(115,130))
        self.assertEqual(map_event(16,rows,"x",1),(100,130))
        self.assertIsNone(map_event(9,rows,"x"))
        self.assertIsNone(map_event(16,rows,"another_boot"))
        self.assertIsNone(map_event(16,rows,"x",2))

    def test_pair(self):
        self.assertEqual(compare((10,20),(25,32),17),((5,22),"above"))
        self.assertEqual(compare((10,20),(25,32),16)[1],"indeterminate")
        self.assertEqual(compare((10,20),(25,32),17,5)[1],"indeterminate")
        self.assertEqual(compare((10,20),(15,25),30)[1],"indeterminate")
        self.assertEqual(compare(None,(15,25),30)[1],"indeterminate")
        self.assertEqual(compare((35,40),(15,25),30)[1],"below")

    def test_integer_boundary(self):
        second=10**9
        self.assertEqual(age_gate(100,(114*second,116*second-1)),"within")
        self.assertEqual(age_gate(100,(116*second,117*second)),"outside")
        self.assertEqual(age_gate(100,(116*second-1,116*second)),"indeterminate")
        self.assertEqual(age_gate(100,None),"indeterminate")

    def test_nearest_rank(self):
        self.assertEqual(stats([1]*99+[10])["p99"],1)
        self.assertEqual(counts([2*MS,2*MS+1])["within_2ms"],1)


if __name__=="__main__":
    unittest.main()
