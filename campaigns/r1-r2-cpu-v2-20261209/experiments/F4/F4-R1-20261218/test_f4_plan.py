import csv
import unittest
from collections import Counter
from pathlib import Path
from itertools import product
from f4_plan import roster

class PlanTests(unittest.TestCase):
    def test_grid(self):
        rows=roster()
        self.assertEqual(len({x['slot'] for x in rows}),48)
        self.assertEqual(sum(r['attempts'] for r in rows),270000)
        self.assertEqual(Counter((r['user_cpus'],r['observation'],r['concurrency']) for r in rows),
                         Counter({k:3 for k in product([2,8],['ON','OFF'],[1,2,4,8])}))
        self.assertTrue(all(x['attempts']==1500*x['concurrency'] and x['stage']=='proposed'
                           and '--run-id' not in x['argv'] and '--op=exec' in x['argv'] for x in rows))
    def test_pairing(self):
        rows=roster()
        for a,b in zip(rows[::2],rows[1::2]):
            self.assertEqual({a['observation'],b['observation']},{'ON','OFF'})
            self.assertTrue(all(a[k]==b[k] for k in ('block','node','user_cpus','agent','argv')))
        for block in (1,2,3):
            parts=[[r['argv'] for r in rows if r['user_cpus']==p and r['block']==block] for p in (2,8)]
            self.assertEqual(*parts)
    def test_manifest(self):
        rows=list(csv.DictReader(Path(__file__).with_name('roster.csv').read_text(encoding='utf8').splitlines()))
        self.assertEqual(rows,[{k:str(v) for k,v in row.items()} for row in roster()])

if __name__=='__main__':unittest.main()
