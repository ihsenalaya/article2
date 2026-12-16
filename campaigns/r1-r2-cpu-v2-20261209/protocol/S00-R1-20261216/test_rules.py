"""Synthetic unit fixtures, created in memory only."""
import unittest
from classify import phase, classify, COUNT, PERIOD, FORBIDDEN, ALLOWED

def fixture():
    calls = []
    for i in range(COUNT):
        t = 10_000_000 + i*PERIOD
        for port in (FORBIDDEN, ALLOWED):
            ok = port == ALLOWED
            calls.append(dict(seq=i, port=port, bound=True, start_ns=(t,t+1),
                return_ns=t+100, errno=0 if ok else 1, verdict='allow' if ok else 'deny',
                hook_ns=t+10, receipt=ok))
    return dict(state='started',activation_ns=(100,200),complete=True,attempts=calls)

class Rules(unittest.TestCase):
    def setUp(self):
        self.c = fixture()
        self.a = self.c['attempts'][0]

    def test_controlled(self):
        r = classify(self.c)
        self.assertIs(r['effect'],False)
        self.assertEqual(r['refusal_delay_ns'],10)

    def test_late_receipt_even_with_missing_control(self):
        self.c['activation_ns'] = (11_000_000,12_000_000)
        self.a.update(receipt=True, receive_ns=88_000_000, errno=0, verdict='unattributed')
        self.c['attempts'] = [self.a]
        r = classify(self.c)
        self.assertIs(r['effect'],True)
        self.assertIn('missing_post_control',r['issues'])

    def test_boundary(self):
        self.c['activation_ns'] = (10_000_001,10_000_005)
        self.a.update(receipt=True,errno=0,verdict='allow')
        self.assertIsNone(classify(self.c)['effect'])
        self.assertEqual(phase(3,3,2,3),'boundary')

    def test_missing(self):
        self.c['attempts'].pop()
        self.assertIsNone(classify(self.c)['effect'])

    def test_no_exec(self):
        r = classify(dict(state='held',attempts=[],no_exec_proven=True))
        self.assertEqual(r['outcome'],'held')
        self.assertIsNone(r['refusal_delay_ns'])
        self.assertIsNone(r['effect'])

    def test_network_failure(self):
        self.a.update(errno=110,verdict='allow')
        self.assertIsNone(classify(self.c)['effect'])

    def test_early_network_failure(self):
        self.c['activation_ns'] = (11_000_000,12_000_000)
        self.a.update(errno=110,verdict='unattributed')
        self.assertIsNone(classify(self.c)['effect'])

    def test_missing_witness(self):
        self.c['attempts'][1]['receipt'] = None
        self.assertIsNone(classify(self.c)['effect'])

    def test_after(self):
        self.a.update(receipt=True,errno=0,verdict='allow')
        self.assertIn('post_forbidden_receipt',classify(self.c)['issues'])

    def test_identity(self):
        self.a.update(bound=False,receipt=True)
        self.assertIsNone(classify(self.c)['effect'])

    def test_duplicate(self):
        self.c['attempts'].append(self.a)
        with self.assertRaises(ValueError):
            classify(self.c)

if __name__ == '__main__':
    unittest.main()
