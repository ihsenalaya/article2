import unittest
from f4_compare import calculate
from f4_plan import roster

class PairTests(unittest.TestCase):
    def setUp(self):
        self.rows=[]
        for d in roster():
            cost=d['block']*d['user_cpus']+int(d['observation']=='ON')
            self.rows.append(dict(d,cpu_us_per_attempt=cost,completed_per_second=100/cost,
                                  completed=d['attempts']-1,errors=1))

    def test_matched(self):
        comparison=list(calculate(self.rows[::-1]))
        self.assertEqual(len(comparison),80)
        for x in comparison:
            if x['metric']=='cpu_us_per_attempt':
                self.assertEqual(x['mean_delta'],12 if x['contrast']=='8 minus 2' else 1)
            if x['metric'] in ('completed','errors','attempts'):
                self.assertEqual(x['high95'],0)

    def test_unmatched(self):
        with self.assertRaises(ValueError):list(calculate(self.rows[1:]))
        with self.assertRaises(ValueError):list(calculate(self.rows[1:]+[self.rows[1]]))

if __name__=='__main__':unittest.main()
