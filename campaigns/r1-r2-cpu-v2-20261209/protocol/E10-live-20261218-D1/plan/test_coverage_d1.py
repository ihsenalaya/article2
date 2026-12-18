"""Accounting regressions on cumulative, sanitized D1 receipts."""
import tempfile,unittest,shutil
from pathlib import Path
import coverage_d1 as c

class Inventory(unittest.TestCase):
    def test_prefix_gap(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/'valid-01').mkdir()
            (base/'valid-03').mkdir()
            with self.assertRaises(ValueError):
                c.prefixes(base,'valid')
            (base/'valid-02').mkdir()
            self.assertEqual(len(c.prefixes(base,'valid')),3)
    def test_no_pseudoreplication(self):
        measured=c.run()
        roster=measured['functional_inventory']
        self.assertEqual(roster['planned'],240)
        self.assertEqual(len(roster['conditions']),24)
        self.assertEqual(roster['documented']+roster['missing'],240)
        self.assertEqual(measured['cost']['pilot']['observed'],20)
        self.assertEqual(measured['cost']['main']['observed'],300)
        self.assertEqual(measured['signatures'],1000)
        self.assertFalse(measured['hardware_qualification'])
        for r in roster['conditions']:
            self.assertEqual(r['planned'],10)
            if r['family'] in ('quality','binding','network','recreation'):
                self.assertEqual(r['documented'],0)
    def test_truncated_ancestry(self):
        plan=c.read(c.ROOT/'frozen.json')
        slots={s['slot']:s for s in plan['slots'] if 'case' in s}
        with tempfile.TemporaryDirectory() as d:
            data=Path(d)
            target=data/'q8'
            target.mkdir()
            for f in ('controls.json','freeze.json'):
                shutil.copyfile(c.DATA/'q8'/f,target/f)
            shutil.copytree(c.DATA/'q8/valid-01',target/'valid-01')
            source=c.read(target/'freeze.json')
            source['cycles'][0]['parent']='D1-F-valid-02'
            (target/'freeze.json').write_text(c.json.dumps(source))
            with self.assertRaisesRegex(ValueError,'wrong parent'):
                c.functional(data,slots)
    def test_foreign_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'nv1-01').write_text('not a directory')
            with self.assertRaises(ValueError):
                c.prefixes(Path(d),'nv1')
if __name__=='__main__':
    unittest.main(verbosity=2)
