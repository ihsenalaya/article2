"""The independent review accepts a clean synthetic series and finds planted problems. No cloud. Run: python3 -B test_check.py
The synthetic slot is built with the builder of the experiment's own tests; only the checker under test is independent."""
import json,os,shutil,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
EXP=os.environ.get('E3_EXP_DIR')
sys.path[:0]=[EXP] if EXP else []
import test_raudit as T,raudit

ID='E3-R2-20261217-B'
class Review(unittest.TestCase):
    def series(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        C=Path(tmp.name)/'campaign'
        rev=C/'review'/'E3'/'R';rev.mkdir(parents=True);shutil.copy(here/'check.py',rev/'check.py')
        X=C/'experiments'/'E3'/ID;(C/'protocol'/ID).mkdir(parents=True)
        (C/'protocol'/ID/'slots.csv').write_text('slot,block,version,condition,mode,pod,generations\nE3-001,1,revision,poll-100,enforce,11,3\n')
        d=X/'records'/'E3-001';(X/'records').mkdir(parents=True);T.build(d,**kw)
        a=X/'analysis'/'E3-001';res=raudit.audit(d,a)
        (a/'classification.json').write_text(json.dumps({'class':'evaluable','reason':'complete'}))
        (X/'ledger.jsonl').write_text('')
        return C,rev,d,a
    def run_check(self,rev,complete=True):
        sys.path.insert(0,str(rev))
        import importlib
        sys.modules.pop('check',None)
        import check
        importlib.reload(check)
        return check.main(rev/'results',complete)
    def test_clean_series_passes(self):
        C,rev,d,a=self.series()
        self.assertEqual(self.run_check(rev),[])
        self.assertEqual(json.loads((rev/'results'/'summary.json').read_text())['problems'],[])
    def test_unapplied_and_hybrid_agree_with_the_audit(self):
        C,rev,d,a=self.series(skip={5,6,7},hybrid=True)
        self.assertEqual(self.run_check(rev),[])
    def test_planted_difference_is_found(self):
        C,rev,d,a=self.series()
        r=json.loads((a/'result.json').read_text());r['levels'][1]['switches_seen']+=1
        (a/'result.json').write_text(json.dumps(r))
        self.assertTrue(any('switches_seen' in p for p in self.run_check(rev)))
    def test_tampered_archive_is_found(self):
        C,rev,d,a=self.series()
        (d/'updates.jsonl').write_text((d/'updates.jsonl').read_text().replace('"http":200','"http":201',1))
        self.assertTrue(any('checksum' in p for p in self.run_check(rev)))
    def test_missing_position_with_complete(self):
        C,rev,d,a=self.series()
        (a/'classification.json').unlink()
        self.assertTrue(any('not run' in p for p in self.run_check(rev)))
if __name__=='__main__':unittest.main()
