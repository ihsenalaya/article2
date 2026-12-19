"""Only temporary test fixtures. No connections or hardware operations."""
import csv
import json
from pathlib import Path
import tempfile
import unittest
from f4_assemble import assemble,run
from f4_plan import roster
from test_f4_qualification import write_fixture
import f4_preflight

class FolderTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'archive'
        self.root.mkdir()
        self.out=Path(tmp.name)/'outputs'
        self.first=roster()[0]

    def make(self,name,row,kind='formal',retry_of=None):
        d=self.root/name
        d.mkdir()
        write_fixture(d,row,kind=kind,retry_of=retry_of)
        return d

    def test_grid(self):
        self.make('pilot',self.first,'pilot')
        for d in roster():self.make('attempt-'+d['slot'],d)
        run(self.root,self.out)
        for file,count in [('attempts.csv',49),('index.csv',48),('metrics/trials.csv',48),('metrics/paired.csv',80)]:
            with (self.out/file).open(encoding='utf-8',newline='') as f:self.assertEqual(len(list(csv.DictReader(f))),count)
        self.assertFalse(any(self.root.glob('*.csv')))

    def test_missing_and_duplicate(self):
        self.make('a',self.first)
        with self.assertRaises(ValueError):run(self.root,self.out)
        self.make('b',self.first)
        with self.assertRaises(ValueError):assemble(self.root)

    def test_retry(self):
        d=self.make('broken',self.first)
        r=json.loads((d/'receipt.json').read_bytes())
        reason='truncated output'
        failure=dict(slot=r['slot'],attempt='broken',classification='technical',reason=reason)
        (d/'exclusion.json').write_text(json.dumps(failure),encoding='utf-8')
        with self.assertRaisesRegex(ValueError,'evaluable'):assemble(self.root)
        (d/'stdout.json').write_bytes(b'{')
        parent=dict(slot=r['slot'],attempt='broken',kind='formal',uid=r['uid'],status='technical_failure',reason=reason)
        self.make('replacement',self.first,'retry',parent)
        ledger,index,missing=assemble(self.root)
        self.assertEqual((len(ledger),len(index),len(missing)),(2,1,47))
        self.assertEqual(index[0]['attempt'],'replacement')
        failure['reason']='unrelated'
        (d/'exclusion.json').write_text(json.dumps(failure),encoding='utf-8')
        with self.assertRaisesRegex(ValueError,'corresponding'):assemble(self.root)

    def test_offline_preflight(self):
        actual=f4_preflight.inspect()
        self.assertEqual(json.loads(Path(__file__).with_name('preflight.json').read_bytes()),actual)
        self.assertEqual((actual['formal_started'],actual['proposed_attempts']),(0,270000))

if __name__=='__main__':unittest.main()
