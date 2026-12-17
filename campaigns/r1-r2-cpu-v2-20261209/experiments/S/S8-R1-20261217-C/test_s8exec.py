import json,tempfile,unittest
from pathlib import Path
import s8exec as x
import s8class,s8cfg
import test_fixture_topup;test_fixture_topup.install()
def ev(root,kind,row,attempt=1,**extra):
    with (root/'ledger.jsonl').open('a') as f:
        f.write(json.dumps(dict(event=kind,series=root.name,slot=x.slot_name(row,attempt),unit=row['unit'],attempt=attempt,**extra))+'\n')
def classify(root,row,cls,reason,attempt=1,outcome=None):
    slot=x.slot_name(row,attempt)
    (root/'analysis'/slot).mkdir(parents=True,exist_ok=True)
    p=x.classification_path(root,slot)
    p.write_text(json.dumps({'class':cls,'reason':reason,'slot':slot,'unit':row['unit']},sort_keys=True,indent=2)+'\n')
    ev(root,'classified',row,attempt,summary=x.sha(p),**{'class':cls},reason=reason)
class Resume(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/'S8-R1-20261217-B';self.root.mkdir()
        self.plan=x.plan_units()
    def tearDown(self):self.tmp.cleanup()
    def finish(self,i,cls='evaluable',reason='no_observed_effect',attempt=1,bad=0):
        u,rows=self.plan[i]
        for k,r in enumerate(rows):
            ev(self.root,'reserved',r,attempt);ev(self.root,'sealed',r,attempt)
            classify(self.root,r,'non_evaluable' if k<bad else cls,'clock_bound' if k<bad else reason,attempt)
    def test_empty(self):
        self.assertEqual(x.resume(self.root,self.plan)[0],[])
    def test_finished_delay_unit(self):
        self.finish(0)
        done,classes=x.resume(self.root,self.plan)
        self.assertEqual(done,['D-01']);self.assertEqual(classes['D-01']['verdict'],'usable')
    def test_open_unit_stops(self):
        u,rows=self.plan[0]
        ev(self.root,'reserved',rows[0]);ev(self.root,'sealed',rows[0])
        with self.assertRaises(ValueError):x.resume(self.root,self.plan)
    def test_inconclusive_series_is_retried_then_accepted(self):
        for i in range(20):self.finish(i)
        j=20;n=len(self.plan[j][1])
        self.finish(j,bad=n//2)
        done,classes=x.resume(self.root,self.plan)
        self.assertEqual(len(done),20);self.assertEqual(classes[self.plan[j][0]['unit']]['verdict'],'inconclusive')
        self.assertEqual(classes[self.plan[j][0]['unit']]['attempts'],1)
        self.finish(j,bad=n//2,attempt=2)
        done,classes=x.resume(self.root,self.plan)
        self.assertEqual(len(done),21);self.assertEqual(classes[self.plan[j][0]['unit']]['attempts'],2)
    def test_changed_classification_is_refused(self):
        self.finish(0)
        p=x.classification_path(self.root,self.plan[0][1][0]['slot'])
        p.write_text(p.read_text().replace('evaluable','non_evaluable'))
        with self.assertRaises(ValueError):x.resume(self.root,self.plan)
class Classify(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);(self.root/'analysis').mkdir();(self.root/'records').mkdir()
        self.row=dict(slot='S8-001',unit='C-01',stratum='conc_10',delay_ms=0,concurrency=10,member=1)
        self.d=self.root/'records'/'S8-001';self.d.mkdir()
    def tearDown(self):self.tmp.cleanup()
    def test_report(self):
        (self.root/'analysis'/'S8-001').mkdir();(self.root/'analysis'/'S8-001'/'result.json').write_text('{}')
        c=x.classify_start(self.root,self.row,self.d,dict(classification='no_observed_effect',attested=True),None)
        self.assertEqual((c['class'],c['reason'],c['attested']),('evaluable','no_observed_effect',True))
    def test_error_in_a_running_start(self):
        (self.d/'probe.jsonl').write_text('{"a":1}\n')
        c=x.classify_start(self.root,self.row,self.d,None,'ValueError: syscall count')
        self.assertEqual((c['class'],c['reason']),('non_evaluable','trace_incomplete'))
    def test_never_started_is_suspended(self):
        c=x.classify_start(self.root,self.row,self.d,None,'ValueError: whatever')
        self.assertEqual(c['class'],'suspended')
    def test_incomplete_seal_wins_over_a_report(self):
        (self.d/'probe.jsonl').write_text('{"a":1}\n')
        c=x.classify_start(self.root,self.row,self.d,None,None,'seal:ValueError:hold before deletion: D-final.json')
        self.assertEqual((c['class'],c['reason']),('non_evaluable','no_live_binding'))
if __name__=='__main__':unittest.main()
