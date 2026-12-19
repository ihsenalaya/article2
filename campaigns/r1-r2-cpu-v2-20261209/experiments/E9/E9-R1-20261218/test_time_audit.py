import unittest
from time_audit import Timeline,interval

def packet(a,b,c,d):
    item={f't{i}':dict(monotonic_ns=t) for i,t in enumerate((a,b,c,d),1)}
    return dict(status='observed',**item)

class Timing(unittest.TestCase):
    def setUp(self):
        self.axis=Timeline([packet(i,i+20,i+21,i+4) for i in [0,20,40,60,80,100,120]])

    def test_strict_envelope(self):
        self.assertEqual(self.axis.span(29),(0,24))
        self.assertEqual(self.axis.span(40),(0,24))
        self.assertEqual(self.axis.span(41),(20,44))
        with self.assertRaises(ValueError):self.axis.span(20)
        with self.assertRaises(ValueError):self.axis.span(141)

    def test_certain(self):
        a,b=self.axis.certain(20,84)
        self.assertEqual((a,b),(40,81))
        for t in range(a+1,b):
            lo,hi=self.axis.span(t)
            self.assertTrue(20<=lo<=hi<84)

    def test_enforced_receipt(self):
        row=interval(19,38,43,self.axis)
        self.assertEqual((row['low_ns'],row['high_ns']),(1,19))
        with self.assertRaises(ValueError):interval(10,17,43,self.axis)
        self.assertNotIn('high_ns',interval(10,None,None,self.axis))

    def test_time_reversal(self):
        with self.assertRaises(ValueError):
            Timeline([packet(2,7,9,4), packet(5,3,7,9)])
