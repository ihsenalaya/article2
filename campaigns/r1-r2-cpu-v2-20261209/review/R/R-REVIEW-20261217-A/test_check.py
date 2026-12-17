"""Tests of the independent checker on synthetic slots built with the series' own synthetic builder (test_raudit.build).
Run: RTREE=<experiments/R/R00-R2-20261217-A> python3 -B test_check.py   (RTREE defaults to the series tree of this repository)."""
import csv,hashlib,importlib.util,json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
RTREE=Path(os.environ.get('RTREE') or HERE.parents[2]/'experiments'/'R'/'R00-R2-20261217-A')
sys.path[:0]=[str(RTREE)]
import test_raudit,raudit,rclass          # the series' audit: only used to produce the reference result of a synthetic slot
spec=importlib.util.spec_from_file_location('rcheck',HERE/'check.py');rcheck=importlib.util.module_from_spec(spec);spec.loader.exec_module(rcheck)

def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()

class Derive(unittest.TestCase):
    def slot(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        d=Path(tmp.name)/'R-001';test_raudit.build(d,**kw)
        return d,Path(tmp.name)/'out'
    def test_denied_matches_the_audit(self):
        d,out=self.slot(denial=6)
        a=raudit.audit(d,out);r=rcheck.derive(d)
        self.assertEqual(r['problems'],[]);self.assertEqual(r['outcome'],'denied')
        self.assertEqual(rcheck.compare_audit('R-001',r,a),[])
        self.assertEqual((r['first_denied_index'],r['last_success_index']),(126,125))
        self.assertEqual(r['via'],'poll')
    def test_every_denial_position_matches_the_audit(self):
        for denial in (0,1,3,12,40):
            d,out=self.slot(denial=denial)
            a=raudit.audit(d,out);r=rcheck.derive(d)
            self.assertEqual(rcheck.compare_audit('R-001',r,a),[],denial)
    def test_no_denial(self):
        d,out=self.slot(denial=None)
        a=raudit.audit(d,out);r=rcheck.derive(d)
        self.assertEqual((r['outcome'],r['problems'],r['delays']),('no_denial',[],{}))
        self.assertEqual(rcheck.compare_audit('R-001',r,a),[])
    def test_problems(self):
        for kw,expected in ((dict(denial=6,drop_pre=30),'baseline not allowed'),(dict(denial=6,bad_witness=True),'witness mismatch'),
                            (dict(denial=6,omit_stage=True),'stage record missing'),(dict(denial=6,anchor_gap=True),'inter-machine budget')):
            d,out=self.slot(**kw);r=rcheck.derive(d)
            self.assertTrue(any(expected in p for p in r['problems']),(kw,r['problems']))
    def test_allowed_after_denial_is_an_anomaly(self):
        d,out=self.slot(denial=6,allowed_after_denial=True);r=rcheck.derive(d)
        self.assertIn('allowed attempt after a denied attempt',r.get('anomaly',''))
    def test_integrity(self):
        d,out=self.slot(denial=6)
        self.assertEqual(rcheck.integrity(d),[])
        (d/'agent.log').write_text('changed\n')
        self.assertEqual(rcheck.integrity(d),['checksum agent.log'])
        (d/'extra.txt').write_text('x')
        self.assertTrue(any('SHA256SUMS lists' in p for p in rcheck.integrity(d)))

class Series(unittest.TestCase):
    """Whole checker on a two-position series: R-001 evaluable; R-002 not evaluable (30 failed attempts before the request), retried and evaluable."""
    def make(self,tamper=None):
        tmp=Path(tempfile.mkdtemp());self.addCleanup(shutil.rmtree,tmp,True)
        ID=rcheck.ID
        review=tmp/'review'/'R'/'R-REVIEW';review.mkdir(parents=True)
        shutil.copy(HERE/'check.py',review/'check.py')
        N=tmp/'protocol'/ID;X=tmp/'experiments'/'R'/ID
        (N).mkdir(parents=True);(X/'records').mkdir(parents=True);(X/'analysis').mkdir()
        rows=[dict(slot='R-001',block=1,version='revision',condition='poll-500'),dict(slot='R-002',block=1,version='revision',condition='poll-500')]
        with (N/'slots.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
        ledger=[]
        def add(name,**kw):
            d=X/'records'/name;test_raudit.build(d,**kw)
            (d/'slot.json').write_text(json.dumps(dict(series=test_raudit.ID,slot=name,trial=test_raudit.TRIAL,name=test_raudit.NAME,version='revision',condition='poll-500',poll_ms=500,watch=0)))
            subprocess.run('sha256sum $(ls | grep -v ^SHA256SUMS$) > SHA256SUMS',shell=True,cwd=d,check=True)
            a=X/'analysis'/name;a.mkdir()
            try:
                res=raudit.audit(d,a);cls,reason=rclass.classify_report(res)
                error=None
            except Exception as e:
                cls,reason=rclass.classify_error(type(e).__name__+': '+str(e),started=True);error=str(e)
            (a/'classification.json').write_text(json.dumps(dict(slot=name,**{'class':cls},reason=reason,error=error)))
            ledger.extend([dict(event='reserved',slot=name,series=ID),dict(event='sealed',slot=name,series=ID,digest=sha(d/'SHA256SUMS')),
                           dict(event='classified',slot=name,series=ID,summary=sha(a/'classification.json'))])
            return d
        add('R-001',denial=6)
        add('R-002',denial=6,drop_pre=30)
        add('R-002-r2',denial=3)
        (X/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in ledger))
        if tamper:tamper(X)
        return review,X
    def run_check(self,review,*args):
        out=subprocess.run([sys.executable,'-B',str(review/'check.py'),*args,str(review/'out')],capture_output=True,text=True)
        return out.returncode,json.loads((review/'out'/'summary.json').read_text()),out.stdout
    def test_clean_series(self):
        review,X=self.make()
        rc,s,text=self.run_check(review,'--complete')
        self.assertEqual(rc,0,text)
        self.assertEqual((s['positions'],s['started'],s['evaluable'],s['tries'],s['non_evaluable_tries']),(2,2,2,3,1))
        self.assertEqual(s['problems'],[])
        with (review/'out'/'slots.csv').open() as f:rows=list(csv.DictReader(f))
        self.assertEqual([r['slot'] for r in rows],['R-001','R-002','R-002-r2'])
        self.assertEqual([r['audit_class'] for r in rows],['evaluable','non_evaluable','evaluable'])
    def test_tampered_archive_is_reported(self):
        def tamper(X):(X/'records'/'R-001'/'agent.log').write_text('x\n')
        review,X=self.make(tamper)
        rc,s,text=self.run_check(review)
        self.assertEqual(rc,1);self.assertTrue(any('checksum agent.log' in p for p in s['problems']),s['problems'])
    def test_missing_retry_fails_complete_mode(self):
        def tamper(X):
            shutil.rmtree(X/'records'/'R-002-r2');shutil.rmtree(X/'analysis'/'R-002-r2')
            keep=[json.loads(l) for l in (X/'ledger.jsonl').read_text().splitlines()]
            (X/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in keep if e['slot']!='R-002-r2'))
        review,X=self.make(tamper)
        self.assertEqual(self.run_check(review)[0],0)                       # a series still running is not a problem by itself
        rc,s,text=self.run_check(review,'--complete')
        self.assertEqual(rc,1);self.assertTrue(any('final try is non_evaluable' in p for p in s['problems']),s['problems'])
    def test_slot_in_flight(self):
        def tamper(X):
            d=X/'records'/'R-002-r2';(d/'SHA256SUMS').unlink()
            shutil.rmtree(X/'analysis'/'R-002-r2')
            keep=[json.loads(l) for l in (X/'ledger.jsonl').read_text().splitlines()]
            (X/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in keep if not (e['slot']=='R-002-r2' and e['event']!='reserved')))
        review,X=self.make(tamper)
        rc,s,text=self.run_check(review)
        self.assertEqual(rc,0,text);self.assertEqual(s['in_flight'],['R-002-r2']);self.assertEqual(s['problems'],[])
        rc,s,text=self.run_check(review,'--complete')
        self.assertEqual(rc,1);self.assertTrue(any('still in flight' in p for p in s['problems']))
    def test_orphan_archive_and_ledger_gap(self):
        def tamper(X):
            shutil.copytree(X/'records'/'R-001',X/'records'/'R-009')
            keep=[json.loads(l) for l in (X/'ledger.jsonl').read_text().splitlines()]
            (X/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in keep if not (e['slot']=='R-001' and e['event']=='classified')))
        review,X=self.make(tamper)
        rc,s,text=self.run_check(review)
        self.assertEqual(rc,1)
        self.assertTrue(any('archive of no roster position' in p for p in s['problems']))
        self.assertTrue(any('ledger events' in p for p in s['problems']))

    def test_later_block_is_out_of_scope(self):
        def tamper(X):
            N=X.parents[2]/'protocol'/X.name
            with (N/'slots.csv').open() as f:rows=list(csv.DictReader(f))
            rows.append(dict(rows[0],slot='R-003',block=5))
            with (N/'slots.csv').open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
            shutil.copytree(X/'records'/'R-001',X/'records'/'R-003')
            ledger=[json.loads(l) for l in (X/'ledger.jsonl').read_text().splitlines()]
            ledger+=[dict(event='reserved',slot='R-003',series=rcheck.ID)]
            (X/'ledger.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in ledger))
        review,X=self.make(tamper)
        rc,s,text=self.run_check(review,'--complete')
        self.assertEqual(rc,0,text)
        self.assertEqual(s['out_of_scope'],['R-003']);self.assertEqual(s['positions'],2);self.assertEqual(s['blocks'],4)
        self.assertEqual(s['in_flight'],[])
        with (review/'out'/'slots.csv').open() as f:self.assertNotIn('R-003',[r['slot'] for r in csv.DictReader(f)])
        rc,s,text=self.run_check(review,'--complete','--blocks','5')       # with the block in scope the same slot is a problem (reserved only, never sealed)
        self.assertEqual(rc,1)

if __name__=='__main__':unittest.main()
