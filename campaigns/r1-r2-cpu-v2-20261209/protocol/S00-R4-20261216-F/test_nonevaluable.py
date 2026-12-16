"""The non-evaluable rule, tested on the archived R4-E trial SR4-051 (the trial that motivated it)."""
import json,shutil,tempfile,unittest
from pathlib import Path
import nonevaluable
from policy_s import get,rows

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parents[1]/'experiments/S/S00-R4-20261216-E/records/SR4-051'

def write_rows(path,items):
    path.write_bytes(b''.join((json.dumps(i,sort_keys=True)+'\n').encode() for i in items))

class NonEvaluable(unittest.TestCase):
    def setUp(self):
        self.tmp=Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree,self.tmp,True)
        self.d=self.tmp/'records'/'SR4-051'
        shutil.copytree(SOURCE,self.d)

    def test_archived_trial_is_non_evaluable(self):
        found=nonevaluable.determine(self.d)
        self.assertEqual(found['reason'],nonevaluable.REASON)
        self.assertEqual(found['appraised'],8)
        self.assertEqual(found['sequences'],[3,4,5])
        self.assertEqual(len(found['reports']),3)

    def test_pilots_and_controls_are_never_tolerated(self):
        pilot=self.tmp/'calibration'/'pilot-01'
        pilot.parent.mkdir()
        shutil.copytree(SOURCE,pilot)
        self.assertIsNone(nonevaluable.determine(pilot))

    def test_a_selected_capture_is_not_non_evaluable(self):
        (self.d/'collection.json').write_text(json.dumps(dict(selected=True,end_ns=1)))
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_a_valid_verdict_is_not_non_evaluable(self):
        items=rows(self.d/'verdicts.jsonl')
        out=json.loads(items[-1]['stdout'])
        out['valid']=True
        for c in out['checks']:c['passed']=True
        items[-1]['stdout']=json.dumps(out,indent=2);items[-1]['verdict']=out;items[-1]['rc']=0
        write_rows(self.d/'verdicts.jsonl',items)
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_any_other_failed_check_is_not_tolerated(self):
        items=rows(self.d/'verdicts.jsonl')
        out=json.loads(items[0]['stdout'])
        out['checks'][0]['passed']=False
        items[0]['stdout']=json.dumps(out,indent=2);items[0]['verdict']=out
        write_rows(self.d/'verdicts.jsonl',items)
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_no_appraisal_is_not_non_evaluable(self):
        (self.d/'verdicts.jsonl').write_bytes(b'')
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_missing_calls_are_not_tolerated(self):
        write_rows(self.d/'probe.jsonl',rows(self.d/'probe.jsonl')[:-1])
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_an_activation_proof_excludes_the_rule(self):
        for name in nonevaluable.ACTIVATION:
            (self.d/name).write_text('{}')
            self.assertIsNone(nonevaluable.determine(self.d),name)
            (self.d/name).unlink()

    def test_unfinished_probe_is_not_tolerated(self):
        (self.d/'end.json').write_text(json.dumps(dict(alive=False)))
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_rejections_must_match_appraisals(self):
        items=[r for r in rows(self.d/'candidates.jsonl') if r.get('reason')!='external_verifier']
        write_rows(self.d/'candidates.jsonl',items)
        self.assertIsNone(nonevaluable.determine(self.d))

    def test_record_without_outcome(self):
        from facts import preserve
        out=self.tmp/'analysis'/'SR4-051'
        preserve(self.d,out)
        # Teardown files that the acquisition writes after the trial.
        after=get(self.d/'before.json')
        after['start']+=10**10;after['end']+=10**10
        (self.d/'after.json').write_text(json.dumps(after))
        shutil.copy(self.d/'agent-before.json',self.d/'agent-after.json')
        summary=nonevaluable.verify(self.d,out)
        self.assertEqual(summary['classification'],'non_evaluable')
        self.assertEqual((summary['calls'],summary['before'],summary['after']),(1000,0,0))
        self.assertFalse(summary['valid'])
        self.assertIsNone(summary['authorized_control'])
        for key in ('pre_receipts','post_receipts','denied','first_denial_ns'):
            self.assertNotIn(key,summary)
        self.assertEqual(len({summary[k] for k in ('uid','container','decision','policy','trial','slot','report')}),7)
        stats,calls=nonevaluable.evidence(self.d,out,summary)
        self.assertEqual((stats['unresolved_calls'],calls),(None,[]))

    def test_exported_accepts_only_the_tolerated_case(self):
        import controller
        controller.exported(self.d,'S2')
        (self.d/'collection.json').write_text(json.dumps(dict(selected=False,end_ns=1)))
        write_rows(self.d/'verdicts.jsonl',[])
        with self.assertRaises(ValueError):controller.exported(self.d,'S2')

    def test_census_counts_the_pod_and_refuses_other_reasons(self):
        import controller
        from roster import roster
        plan=roster()[:4]
        def record(i,r):
            return dict(slot=r['slot'],condition=r['condition'],version=controller.REFERENCES[r['version']],calls=1000,valid=True,
                        verified_cleanup=True,before=0,after=0,classification='no_observed_effect',boot='b',
                        **{k:k+str(i) for k in ('uid','container','decision','policy','trial','report')})
        reports=[record(i,r) for i,r in enumerate(plan)]
        reports[1].update(classification='non_evaluable',valid=False,non_evaluable=dict(reason=nonevaluable.REASON))
        self.assertEqual(controller.segment_census(reports,plan),4000)
        reports[1]['non_evaluable']=dict(reason='other')
        with self.assertRaises(ValueError):controller.segment_census(reports,plan)
        reports[1].update(non_evaluable=dict(reason=nonevaluable.REASON),valid=True)
        with self.assertRaises(ValueError):controller.segment_census(reports,plan)

    def test_limit_is_finite(self):
        self.assertTrue(0<nonevaluable.LIMIT<=10)

if __name__=='__main__':unittest.main()
