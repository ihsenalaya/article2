"""Negative controls on temporary copies. No contact with the cluster."""
import json,shutil,tempfile,unittest,sys
from pathlib import Path
from analyze import audit,here,load,lines
tool=Path(sys.argv[1]).resolve() if len(sys.argv)>1 and not sys.argv[1].startswith('-') else None

@unittest.skipIf(tool is None, 'provide the pinned verifier path')
class ReplayControls(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.d=self.root/'P-001'
        shutil.copytree(here/'records'/self.d.name,self.d)

    def evaluate(self):
        return audit(self.d,tool,self.root)[0]

    def test_confirmed(self):
        self.assertTrue(self.evaluate()['matches'])

    def test_receiver_event_defeats_denial_claim(self):
        marker=load(self.d/'slot.json')['name']+'-after'
        with (self.d/'receiver.jsonl').open('a') as f:
            f.write(json.dumps(dict(marker=marker,mono=lines(self.d/'client.jsonl')[-1]['pilot_start']))+'\n')
        self.assertFalse(self.evaluate()['matches'])

    def test_network_failure_is_not_kernel_denial(self):
        journal=self.d/'client.jsonl'
        rows=lines(journal)
        rows[-1]['errno']=111
        journal.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        self.assertFalse(self.evaluate()['matches'])

    def test_one_missing_cgroup_disqualifies_order(self):
        log=self.d/'agent.log'
        raw=log.read_text().splitlines(True)
        raw.pop(next(i for i,s in enumerate(raw) if 'msg="cgroup invalidation"' in s))
        log.write_text(''.join(raw))
        self.assertFalse(self.evaluate()['matches'])

    def test_generation_is_mandatory(self):
        path=self.d/'T-after.json'
        obj=load(path)
        obj['status']['policyGeneration']-=1
        path.write_text(json.dumps(obj))
        with self.assertRaises(AssertionError):
            self.evaluate()

    def test_unrelated_key_cannot_verify_signatures(self):
        path=self.d/'public.hex'
        path.write_text('00'*32+'\n')
        with self.assertRaises(AssertionError):
            self.evaluate()

    def test_export_gap(self):
        path=self.d/'policy.jsonl'
        path.write_text(json.dumps(dict(type='WATCH_GAP'))+'\n'+path.read_text())
        with self.assertRaises(AssertionError):
            self.evaluate()

if __name__=='__main__':
    if tool is None:raise SystemExit('usage: test_analysis.py VERIFY_EVIDENCE')
    unittest.main(argv=[sys.argv[0]],verbosity=2)
