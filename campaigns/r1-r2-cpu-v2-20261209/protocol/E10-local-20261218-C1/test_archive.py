"""Private replay-only rejection checks on in-memory copies. The original files stay read-only."""
from pathlib import Path
import copy,sys,unittest
from unittest.mock import patch
import replay
from inventory import rows
class Reject(unittest.TestCase):
    def altered(self,role,change):
        def read(p):
            x=rows(p)
            if p.name==role+'.jsonl':change(x)
            return x
        with patch.object(replay,'rows',read),self.assertRaises((ValueError,KeyError)):
            replay.audit(self.folder)
    def test_incomplete(self):
        self.altered('work',lambda x:x.pop())
    def test_duplicate_grant(self):
        self.altered('kbs',lambda x:x.append(next(t for t in x if t['event']=='decision')))
    def test_missing_verifier(self):
        self.altered('verifier',lambda x:x.remove(next(t for t in x if t['event']=='verify')))
    def test_classification_gap(self):
        def change(records):
            i=next(i for i,t in enumerate(records) if t['event']=='withdrawal')
            records.pop(i-1)
        self.altered('work',change)
    def test_no_counterfactual(self):
        self.altered('verifier',lambda x:x.remove(next(t for t in x if t['event']=='without_T')))
    def test_lot_swap(self):
        def change(x):
            r=next(t for t in x if t['event']=='cost')
            r['lot']=1+r['lot']%10
        self.altered('work',change)
if __name__=='__main__':
    Reject.folder=Path(sys.argv.pop(1))
    unittest.main(verbosity=2)
