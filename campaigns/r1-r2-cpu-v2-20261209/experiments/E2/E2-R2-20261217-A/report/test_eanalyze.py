"""Analysis of E2 on synthetic acquisitions. Run: python3 -B test_eanalyze.py  (needs the experiment modules of the series on sys.path)"""
import csv,json,shutil,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parent)]
import raudit,e2model
import test_raudit as T

def make(tmp,slots,flip=None):
    """A campaign tree with `slots` positions of two policies each; position k uses policies (2k+4, 2k+5). `flip` = {position: (g,i)}."""
    y=tmp/'experiments'/'E2'/T.ID;(y/'report').mkdir(parents=True);n=tmp/'protocol'/T.ID;n.mkdir(parents=True)
    shutil.copyfile(here/'eanalyze.py',y/'report'/'eanalyze.py')
    rows=[]
    for k in range(slots):
        slot='E2-%03d'%(k+1);first=4+2*k
        rows.append(dict(slot=slot,block=1,version='revision',condition='watch-10000',mode='enforce',first_policy=first,count=2))
        d=tmp/'raw'/slot
        T.build(d,policies=[first,first+1],flip=(flip or {}).get(k))
        a=y/'analysis'/slot
        res=raudit.audit(d,a)
        (a/'classification.json').write_text(json.dumps({'slot':slot,'class':'evaluable','reason':'complete','error':None}))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
    return y

class Analysis(unittest.TestCase):
    def run_analysis(self,slots,flip=None):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        y=make(Path(tmp.name),slots,flip)
        out=y/'out'
        sp.run([sys.executable,'-B',str(y/'report'/'eanalyze.py'),str(out)],check=True,capture_output=True)
        return json.loads((out/'results.json').read_text()),out

    def test_agreement(self):
        r,out=self.run_analysis(3)
        self.assertTrue(r['descriptive_only'])
        self.assertEqual(r['counts']['evaluable'],3);self.assertEqual(r['total']['operations'],300)
        self.assertEqual((r['total']['match'],r['total']['undue_allow'],r['total']['wrongful_deny']),(300,0,0))
        self.assertEqual(r['intervals']['decisions']['divergent'],0)
        lo,hi=r['intervals']['decisions']['interval'];self.assertEqual(lo,0.0);self.assertTrue(0.009<hi<0.013,hi)   # 3/300 rule of three, exact two-sided 0.0122
        self.assertEqual(sum(v['operations'] for v in r['by_class'].values()),300)
        self.assertEqual(len((out/'by_policy.csv').read_text().splitlines()),1+6)

    def test_divergence_is_listed(self):
        pol=e2model.policy(4);ops=e2model.operations(4,pol)
        o=next(o for o in ops if e2model.decide(pol,o)[0])
        r,out=self.run_analysis(2,flip={0:(1,o['i'])})
        self.assertEqual(r['total']['wrongful_deny'],1);self.assertEqual(r['divergent_policies'],[4])
        rows=list(csv.DictReader((out/'divergences.csv').open()))
        self.assertEqual(len(rows),1);self.assertEqual((rows[0]['generation'],rows[0]['status'],rows[0]['target']),('1','wrongful_deny',o['target']))
        self.assertIn('| E2-001 | 1 | 4 |',(out/'table.md').read_text())

    def test_exact_interval(self):
        sys.path.insert(0,str(here));import eanalyze
        lo,hi=eanalyze.cp_interval(0,10000);self.assertEqual(lo,0.0);self.assertAlmostEqual(hi,0.000368,places=5)
        lo,hi=eanalyze.cp_interval(5,100);self.assertAlmostEqual(lo,0.0164,places=3);self.assertAlmostEqual(hi,0.1128,places=3)
        self.assertEqual(eanalyze.cp_interval(10,10)[1],1.0)

if __name__=='__main__':unittest.main()
