"""The whole unit loop of s8exec.execute with every cloud-facing call replaced. Checks ledger, classification, retry and resume."""
import json,tempfile,unittest,sys,os
from pathlib import Path
from unittest.mock import patch
import s8exec as x,s8class,s8cfg,segment,run,setup
import roster as plan_lib
import test_fixture_topup;test_fixture_topup.install()

class Fake:
    def __init__(self,root,bad_series=None):
        self.root=root;self.bad=bad_series or {};self.calls=[]
    def drive(self,slot,arm,case,pilot,extra=None,group=None):
        d=self.root/(group or 'records')/slot
        d.mkdir(parents=True)
        (d/'probe.jsonl').write_text('{"x":1}\n')
        run.record(self.root/'ledger.jsonl',event='reserved',series=self.root.name,slot=slot,unit=extra['unit'],attempt=extra['attempt'])
        run.record(self.root/'ledger.jsonl',event='sealed',series=self.root.name,slot=slot,unit=extra['unit'],attempt=extra['attempt'])
        self.calls.append(('drive',slot))
    def audit(self,d,out,verify,expected,private=None):
        out.mkdir(parents=True,exist_ok=True);(out/'result.json').write_text('{}')
        return dict(classification='no_observed_effect',boot='B',attested=True)
    def Series(self,rows,pilot,limit_s=None,group=None):
        fake=self
        class S:
            def __init__(s):
                s.rows=rows;s.incomplete={};s.errors={};s.attempt=rows[0]['attempt']
            def run(s):
                members=[]
                for r in s.rows:
                    d=fake.root/'records'/r['slot'];d.mkdir(parents=True)
                    (d/'probe.jsonl').write_text('{"x":1}\n')
                    row=dict(r,series=fake.root.name)
                    run.record(fake.root/'ledger.jsonl',event='reserved',**{k:row[k] for k in ('series','slot','unit','attempt')})
                    run.record(fake.root/'ledger.jsonl',event='sealed',**{k:row[k] for k in ('series','slot','unit','attempt')})
                    members.append((row,d))
                nbad=fake.bad.get((s.rows[0]['unit'],s.attempt),0)
                for r,d in members[:nbad]:s.incomplete[r['slot']]='seal:ValueError:hold before deletion: D-final.json'
                fake.calls.append(('series',s.rows[0]['unit'],s.attempt,len(members)))
                return members
        return S()
    def audit_series(self,members,analysis,workers=4,skip=()):
        out={}
        for row,d in members:
            if row['slot'] in skip:continue
            (analysis/row['slot']).mkdir(parents=True,exist_ok=True);(analysis/row['slot']/'result.json').write_text('{}')
            out[row['slot']]=(dict(classification='no_observed_effect',boot='B',attested=False),None)
        return out

class Flow(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/'S8-R1-20261217-B';self.root.mkdir()
        for k in ('calibration','records','analysis'):(self.root/k).mkdir()
        (self.root/'enrolled.json').write_text('{"worker":{"boot":"B"}}')
        self.private=Path(self.tmp.name)/'private';self.private.mkdir();(self.private/'latest').write_text(str(int(__import__('time').time())))
        self.fake=Fake(self.root)
        self.published=[];self.steps=[]
    def tearDown(self):self.tmp.cleanup()
    def go(self,units,bad=None):
        import series
        self.fake.bad=bad or {}
        plan=[(u,m) for u,m in x.plan_units()][:units]
        with patch.object(x,'preflight',return_value=None),patch.object(x,'check_clock',return_value=0),patch.object(setup,'clean',return_value={'boot':'B'}),\
             patch.object(run,'here',self.root),patch.object(run,'drive',self.fake.drive),patch.object(x,'audit',self.fake.audit),\
             patch.object(series,'Series',self.fake.Series),patch.object(series,'audit_series',self.fake.audit_series),\
             patch.object(segment,'select',return_value=plan),patch.object(x,'lock',lambda p:__import__('contextlib').nullcontext()):
            return x.execute(self.root,self.private,lambda root,name:self.published.append(name),lambda name:self.steps.append(name))
    def test_delay_units_and_resume(self):
        r=self.go(2)
        self.assertEqual(r,dict(status='complete',units=2))
        led=x.rows(self.root/'ledger.jsonl')
        self.assertEqual(sum(e['event']=='classified' for e in led),6)
        done,_=x.resume(self.root,x.plan_units()[:2])
        self.assertEqual(done,['D-01','D-02'])
        n=len(self.fake.calls)
        r=self.go(2)   # nothing left to do, nothing re-run
        self.assertEqual(len(self.fake.calls),n)
    def test_series_unit_with_a_suspended_share_is_repeated_once(self):
        first=next(i for i,(u,m) in enumerate(x.plan_units()) if u['kind']=='series')
        unit=x.plan_units()[first][0]['unit']
        # all D units are skipped by pre-filling the plan to the series only
        plan=x.plan_units()[first:first+1]
        self.fake.bad={(unit,1):len(plan[0][1])//2}
        import series
        with patch.object(x,'preflight',return_value=None),patch.object(x,'check_clock',return_value=0),patch.object(setup,'clean',return_value={'boot':'B'}),\
             patch.object(run,'here',self.root),patch.object(x,'audit',self.fake.audit),patch.object(series,'Series',self.fake.Series),\
             patch.object(series,'audit_series',self.fake.audit_series),patch.object(segment,'select',return_value=plan),\
             patch.object(x,'lock',lambda p:__import__('contextlib').nullcontext()):
            r=x.execute(self.root,self.private,lambda root,name:self.published.append(name),lambda name:self.steps.append(name))
        self.assertEqual(r['status'],'complete')
        self.assertEqual([c[2] for c in self.fake.calls if c[0]=='series'],[1,2])
        led=x.rows(self.root/'ledger.jsonl')
        slots=[e['slot'] for e in led if e['event']=='classified']
        self.assertEqual(len(slots),2*len(plan[0][1]));self.assertTrue(any(s.endswith('-r2') for s in slots))
        done,classes=x.resume(self.root,plan)
        self.assertEqual(done,[unit]);self.assertEqual(classes[unit]['attempts'],2)
    def test_progress_and_publication(self):
        self.go(1)
        self.assertTrue(any(s.endswith('-start') for s in self.steps))
if __name__=='__main__':unittest.main()
