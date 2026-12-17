"""Independent review of V22 on synthetic campaigns. Run: RTREE=<dir with the experiment modules> python3 -B test_check.py"""
import csv,json,os,shutil,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[os.environ.get('RTREE',str(here.parent/'exp'))]
import raudit,v22model
import test_raudit as T
CID='V22-R2-20261217-C'

def make(tmp,pods=(1,2),mode='expected',flip=None):
    """Campaign tree under tmp with one evaluable position per Pod number of `pods`."""
    y=tmp/'experiments'/'V22'/CID;n=tmp/'protocol'/CID;r=tmp/'review'/'V22'/'REV'
    for p in (y/'records',y/'analysis',y/'report',n,r):p.mkdir(parents=True)
    shutil.copyfile(here/'check.py',r/'check.py')
    roster=[];ledger=[]
    for k,pod in enumerate(pods):
        slot='V22-%03d'%(k+1)
        roster.append(dict(slot=slot,block=k+1,version='revision',condition='watch-10000',mode='enforce',pod=pod,generations=6))
        d=y/'records'/slot
        T.build(d,pod=pod,mode=mode,flip=(flip or {}).get(pod))
        raudit.audit(d,y/'analysis'/slot)
        (y/'analysis'/slot/'classification.json').write_text(json.dumps({'slot':slot,'class':'evaluable','reason':'complete'}))
        ledger+=[dict(event=e,slot=slot) for e in ('reserved','sealed','classified')]
    (y/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in ledger))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(roster[0]),lineterminator='\n');w.writeheader();w.writerows(roster)
    (n/'variants.json').write_text(json.dumps(v22model.archive()))
    (n/'conditions.json').write_text(json.dumps(dict(model_digest=v22model.digest())))
    rows=[];ctl=[]
    for k in range(len(pods)):
        slot='V22-%03d'%(k+1)
        for o in csv.DictReader((y/'analysis'/slot/'operations.csv').open()):rows.append(dict(o,slot=slot))
        for o in csv.DictReader((y/'analysis'/slot/'controls.csv').open()):ctl.append(dict(o,slot=slot))
    for name,data in (('operations.csv',rows),('controls.csv',ctl)):
        with (y/'report'/name).open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(data[0]),lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(data)
    return tmp,r

def review(tmp,r,*extra):
    p=sp.run([sys.executable,'-B',str(r/'check.py'),*extra,str(tmp/'out')],capture_output=True,text=True)
    return p.returncode,json.loads((tmp/'out'/'summary.json').read_text())

class Review(unittest.TestCase):
    def tree(self,**kw):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        return make(Path(t.name),**kw)
    def test_clean(self):
        tmp,r=self.tree()
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['problem_count'],s['operations'],s['match'],s['controls']),(0,0,176,176,44),s['problems'])
        self.assertEqual(s['positions_evaluable'],2);self.assertEqual(s['control_not_allowed'],[])
        self.assertTrue((tmp/'out'/'SHA256SUMS').is_file())
    def test_build_semantics_findings_are_not_problems(self):
        tmp,r=self.tree(mode='predicted')
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['problem_count'],s['prediction_missed']),(0,0,0),s['problems'])
        self.assertEqual(s['match']+s['forbidden_effect']+s['wrongful_deny'],176);self.assertGreater(s['forbidden_effect']+s['wrongful_deny'],0)
    def test_divergence_is_reported_not_a_problem(self):
        pol=v22model.policy(v22model.order(1)[0]);o=next(o for o in v22model.operations(1,pol['index']) if v22model.expected(o['n'],pol['kind']) and o['n']!=5)
        tmp,r=self.tree(flip={1:(1,o['i'])})
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['wrongful_deny'],s['forbidden_effect'],s['match']),(0,1,0,175))
    def test_tampered_archive_is_found(self):
        tmp,r=self.tree()
        f=tmp/'experiments'/'V22'/CID/'records'/'V22-001'/'ops.jsonl'
        f.write_text(f.read_text().replace('"ok":true','"ok":false',1))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('checksum ops.jsonl' in p for p in s['problems']),s['problems'])
    def test_analysis_mismatch_is_found(self):
        tmp,r=self.tree()
        f=tmp/'experiments'/'V22'/CID/'report'/'operations.csv'
        text=f.read_text().replace(',match,',',forbidden_effect,',1);f.write_text(text)
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('differs from the analysis' in p for p in s['problems']),s['problems'])
    def test_control_mismatch_is_found(self):
        tmp,r=self.tree()
        f=tmp/'experiments'/'V22'/CID/'report'/'controls.csv'
        f.write_text(f.read_text().replace(',allow,',',deny,',1))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertIn('native controls differ from the analysis',s['problems'])
    def test_incomplete_series(self):
        tmp,r=self.tree()
        n=tmp/'protocol'/CID
        rows=list(csv.DictReader((n/'slots.csv').read_text().splitlines()))+[dict(slot='V22-003',block=3,version='revision',condition='watch-10000',mode='enforce',pod=3,generations=6)]
        with (n/'slots.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual(rc,1);self.assertIn('not every position ends evaluable',s['problems'])
        rc,s=review(tmp,r)
        self.assertEqual(rc,0)
if __name__=='__main__':unittest.main()
