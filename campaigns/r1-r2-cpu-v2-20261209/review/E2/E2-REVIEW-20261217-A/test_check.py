"""Independent review of E2 on synthetic campaigns. Run: RTREE=<dir with the experiment modules> python3 -B test_check.py"""
import csv,json,os,shutil,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[os.environ.get('RTREE',str(here.parent/'exp'))]
import raudit,e2model
import test_raudit as T
CID='E2-R2-20261217-A'

def make(tmp,slots=2,flip=None,tamper=None,analysis_ok=True):
    """Campaign tree under tmp with `slots` evaluable positions of two policies each (position k: policies 4+2k, 5+2k)."""
    y=tmp/'experiments'/'E2'/CID;n=tmp/'protocol'/CID;r=tmp/'review'/'E2'/'REV'
    for p in (y/'records',y/'analysis',y/'report',n,r):p.mkdir(parents=True)
    shutil.copyfile(here/'check.py',r/'check.py')
    roster=[];ledger=[]
    for k in range(slots):
        slot='E2-%03d'%(k+1);first=4+2*k
        roster.append(dict(slot=slot,block=1,version='revision',condition='watch-10000',mode='enforce',first_policy=first,count=2))
        d=y/'records'/slot
        T.build(d,policies=[first,first+1],flip=(flip or {}).get(k))
        res=raudit.audit(d,y/'analysis'/slot)
        (y/'analysis'/slot/'classification.json').write_text(json.dumps({'slot':slot,'class':'evaluable','reason':'complete'}))
        ledger+=[dict(event=e,slot=slot) for e in ('reserved','sealed','classified')]
    (y/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in ledger))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(roster[0]),lineterminator='\n');w.writeheader();w.writerows(roster)
    (n/'policies.json').write_text(json.dumps(e2model.archive()))
    (n/'conditions.json').write_text(json.dumps(dict(policy_digest=e2model.digest())))
    # the series' own analysis, from the audit outputs
    rows=[]
    for k in range(slots):
        slot='E2-%03d'%(k+1)
        for o in csv.DictReader((y/'analysis'/slot/'operations.csv').open()):rows.append(dict(o,slot=slot))
    with (y/'report'/'operations.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n',extrasaction='ignore');w.writeheader();w.writerows(rows)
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
        self.assertEqual((rc,s['problem_count'],s['operations'],s['match']),(0,0,200,200),s['problems'])
        self.assertEqual(s['positions_evaluable'],2)
        self.assertTrue((tmp/'out'/'SHA256SUMS').is_file())
    def test_divergence_is_reported_not_a_problem(self):
        pol=e2model.policy(4);o=next(o for o in e2model.operations(4,pol) if e2model.decide(pol,o)[0])
        tmp,r=self.tree(flip={0:(1,o['i'])})
        rc,s=review(tmp,r,'--complete')
        self.assertEqual((rc,s['wrongful_deny'],s['undue_allow'],s['match']),(0,1,0,199))
    def test_tampered_archive_is_found(self):
        tmp,r=self.tree()
        f=tmp/'experiments'/'E2'/CID/'records'/'E2-001'/'ops.jsonl'
        f.write_text(f.read_text().replace('"ok":true','"ok":false',1))
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('checksum ops.jsonl' in p for p in s['problems']),s['problems'])
    def test_analysis_mismatch_is_found(self):
        tmp,r=self.tree()
        f=tmp/'experiments'/'E2'/CID/'report'/'operations.csv'
        text=f.read_text().replace(',match,',',undue_allow,',1);f.write_text(text)
        rc,s=review(tmp,r)
        self.assertEqual(rc,1);self.assertTrue(any('differs from the analysis' in p for p in s['problems']),s['problems'])
    def test_incomplete_series(self):
        tmp,r=self.tree()
        n=tmp/'protocol'/CID
        rows=list(csv.DictReader((n/'slots.csv').open()))+[dict(slot='E2-003',block=1,version='revision',condition='watch-10000',mode='enforce',first_policy=8,count=2)]
        with (n/'slots.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
        rc,s=review(tmp,r,'--complete')
        self.assertEqual(rc,1);self.assertIn('not every position ends evaluable',s['problems'])
        rc,s=review(tmp,r)
        self.assertEqual(rc,0)
if __name__=='__main__':unittest.main()
