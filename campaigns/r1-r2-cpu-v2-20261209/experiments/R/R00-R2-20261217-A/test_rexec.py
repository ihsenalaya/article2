"""Position-level retries, resumption and block verdicts of the R executor on a synthetic ledger. No cloud. Run: python3 -B test_rexec.py"""
import json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import rexec,rclass,rcfg,roster
from policy_s import ID,sha

PLAN=rexec.plan_units()

def classification(root,row,name,cls,reason='x'):
    d=root/'analysis'/name;d.mkdir(parents=True,exist_ok=True)
    c=dict(slot=name,unit=row['unit'],attempt=2 if name.endswith('-r2') else 1,version=row['version'],condition=row['condition'],member=int(row['member']),
           **{'class':cls},reason=reason,result=None,error=None)
    (d/'classification.json').write_text(json.dumps(c,sort_keys=True,indent=2)+'\n')
    return c

def ledger(root,row,name,cls,reason='no_denial',complete=True):
    c=classification(root,row,name,cls,reason)
    base=dict(series=root.name,slot=name,unit=row['unit'])
    events=[dict(event='reserved',**base),dict(event='sealed',**base)]
    if complete:events.append(dict(event='classified',attempt=c['attempt'],**{'class':cls},reason=reason,summary=sha(root/'analysis'/name/'classification.json'),**base))
    with (root/'ledger.jsonl').open('a') as f:
        for e in events:f.write(json.dumps(e)+'\n')

class Resume(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/ID;self.root.mkdir()
        self.u1,self.m1=PLAN[0];self.u2,self.m2=PLAN[1]

    def finish(self,u,members,failing=()):
        for i,row in enumerate(members):
            if i in failing:
                ledger(self.root,row,row['slot'],'non_evaluable','witness_mismatch')
                if failing[i]=='twice':ledger(self.root,row,row['slot']+'-r2','non_evaluable','clock_bound')
                else:ledger(self.root,row,row['slot']+'-r2','evaluable')
            else:ledger(self.root,row,row['slot'],'evaluable')

    def test_all_evaluable(self):
        self.finish(self.u1,self.m1)
        finished,classes=rexec.resume(self.root,PLAN)
        self.assertEqual(finished,['B-01']);self.assertEqual(classes['B-01']['verdict'],'usable');self.assertEqual(classes['B-01']['tries'],12)

    def test_retry_replaces_failure(self):
        self.finish(self.u1,self.m1,failing={3:'once'})
        finished,classes=rexec.resume(self.root,PLAN)
        self.assertEqual(finished,['B-01']);c=classes['B-01']
        self.assertEqual((c['tries'],c['counts']['evaluable'],c['counts']['non_evaluable']),(13,12,0))
        self.assertEqual(c['verdict'],'usable')

    def test_failure_twice_is_counted_not_dropped(self):
        self.finish(self.u1,self.m1,failing={0:'twice',1:'twice',2:'twice'})
        finished,classes=rexec.resume(self.root,PLAN)
        c=classes['B-01'];self.assertEqual((c['tries'],c['counts']['evaluable'],c['counts']['non_evaluable']),(15,9,3))
        self.assertEqual(c['verdict'],'inconclusive')   # 3 of 12 positions unresolved: above the 20 % limit

    def test_open_block_stops_the_scan(self):
        self.finish(self.u1,self.m1)
        for row in self.m2[:5]:ledger(self.root,row,row['slot'],'evaluable')
        finished,_=rexec.resume(self.root,PLAN)
        self.assertEqual(finished,['B-01'])

    def test_unfinished_try_raises(self):
        row=self.m1[0];ledger(self.root,row,row['slot'],'evaluable',complete=False)
        with self.assertRaisesRegex(ValueError,'open slot'):rexec.resume(self.root,PLAN)

    def test_foreign_slot_and_held_class(self):
        row=self.m1[0];ledger(self.root,row,'R-999','evaluable')
        with self.assertRaisesRegex(ValueError,'foreign slot'):rexec.resume(self.root,PLAN)
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)/ID;root.mkdir()
        ledger(root,row,row['slot'],'anomaly','agent_replaced')
        with self.assertRaisesRegex(ValueError,'held unit'):rexec.resume(root,PLAN)

    def test_run_block_unit_retries_once_and_resumes(self):
        script={self.m1[2]['slot']:['non_evaluable','evaluable'],self.m1[5]['slot']:['non_evaluable','non_evaluable']}
        calls=[]
        def fake(root,private,row,attempt,boot,pilot=False):
            calls.append((row['slot'],attempt))
            cls=script.get(row['slot'],['evaluable'])[attempt-1]
            name=rexec.slot_name(row,attempt)
            c=classification(root,row,name,cls,'x')
            with (root/'ledger.jsonl').open('a') as f:   # what drive and the executor write for one slot
                for e in ('reserved','sealed'):f.write(json.dumps(dict(event=e,series=root.name,slot=name,unit=row['unit']))+'\n')
            return c
        published=[]
        private=Path(self.tmp.name)/'private';private.mkdir();(private/'latest').write_text('0')   # a publication is due after every slot
        with patch.object(rexec,'run_one',fake):
            out=rexec.run_block_unit(self.root,private,lambda r,l:published.append(l),lambda x:None,self.u1,self.m1,'boot')
        self.assertEqual(len(out),12)
        self.assertEqual([c['class'] for c in out].count('evaluable'),11)
        self.assertEqual([x for x in calls if x[0]==self.m1[2]['slot']],[(self.m1[2]['slot'],1),(self.m1[2]['slot'],2)])
        self.assertEqual([x for x in calls if x[0]==self.m1[5]['slot']],[(self.m1[5]['slot'],1),(self.m1[5]['slot'],2)])
        self.assertEqual(len(calls),14)
        self.assertTrue(published)
        # a second pass after a crash does nothing: every position is resolved in the ledger
        calls.clear()
        with patch.object(rexec,'run_one',fake):
            out2=rexec.run_block_unit(self.root,private,lambda r,l:None,lambda x:None,self.u1,self.m1,'boot')
        self.assertEqual(calls,[]);self.assertEqual([c['slot'] for c in out2],[c['slot'] for c in out])
        finished,classes=rexec.resume(self.root,PLAN)
        self.assertEqual(finished,['B-01']);self.assertEqual(classes['B-01']['counts']['non_evaluable'],1)
        self.assertEqual(classes['B-01']['verdict'],'usable')   # one unresolved position of twelve is within the 20 % limit

class Slots(unittest.TestCase):
    def test_names_and_plan(self):
        self.assertEqual(len(PLAN),20)
        row=PLAN[0][1][0]
        self.assertEqual(rexec.slot_name(row,1),row['slot']);self.assertEqual(rexec.slot_name(row,2),row['slot']+'-r2')
        self.assertEqual(rcfg.MAX_ATTEMPTS,2)

if __name__=='__main__':unittest.main()
