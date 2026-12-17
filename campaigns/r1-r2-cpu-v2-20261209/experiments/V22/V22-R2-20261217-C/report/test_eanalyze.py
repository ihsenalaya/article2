"""Analysis of V22 on synthetic acquisitions. Run: python3 -B test_eanalyze.py  (needs the experiment modules of the series on sys.path)"""
import csv,json,shutil,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parent)]
import raudit,v22model
import test_raudit as T

def make(tmp,pods,mode='expected',flip=None):
    """A campaign tree with one position per Pod number of `pods`. `flip` = {pod: (g,i)}."""
    y=tmp/'experiments'/'V22'/T.ID;(y/'report').mkdir(parents=True);n=tmp/'protocol'/T.ID;n.mkdir(parents=True)
    shutil.copyfile(here/'eanalyze.py',y/'report'/'eanalyze.py')
    rows=[]
    for k,pod in enumerate(pods):
        slot='V22-%03d'%(k+1)
        rows.append(dict(slot=slot,block=k+1,version='revision',condition='watch-10000',mode='enforce',pod=pod,generations=6))
        d=tmp/'raw'/slot
        T.build(d,pod=pod,mode=mode,flip=(flip or {}).get(pod))
        a=y/'analysis'/slot
        raudit.audit(d,a)
        (a/'classification.json').write_text(json.dumps({'slot':slot,'class':'evaluable','reason':'complete','error':None}))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
    return y

class Analysis(unittest.TestCase):
    def run_analysis(self,pods,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        y=make(Path(tmp.name),pods,**kw)
        out=y/'out'
        sp.run([sys.executable,'-B',str(y/'report'/'eanalyze.py'),str(out)],check=True,capture_output=True)
        return json.loads((out/'results.json').read_text()),out

    def test_agreement(self):
        r,out=self.run_analysis([1,2])
        self.assertTrue(r['descriptive_only'])
        self.assertEqual(r['counts']['evaluable'],2);self.assertEqual(r['total']['operations'],176);self.assertEqual(r['counts']['controls'],44)
        self.assertEqual((r['total']['match'],r['total']['forbidden_effect'],r['total']['wrongful_deny']),(176,0,0))
        self.assertEqual(len(r['by_variant']),22);self.assertTrue(all(v['control_allowed']==2 for v in r['by_variant']))
        self.assertEqual(len((out/'combinations.csv').read_text().splitlines()),1+44)
        self.assertEqual(len((out/'controls.csv').read_text().splitlines()),1+44)

    def test_build_semantics_gives_findings_per_variant(self):
        r,out=self.run_analysis([1,2],mode='predicted')
        bad={v['variant'] for v in r['by_variant'] if v['summary']=='divergent'}
        want={n for n in range(1,23) if any(v22model.predicted(n,k)[0]!=v22model.expected(n,k) for k in 'AB')}
        self.assertEqual(bad,want)
        rows=list(csv.DictReader((out/'combinations.csv').read_text().splitlines()))
        self.assertTrue(all(x['prediction_ok']==x['prediction_checked'] for x in rows))
        self.assertIn('no-hook',(out/'table.md').read_text())

    def test_divergence_is_listed(self):
        pol=v22model.policy(v22model.order(1)[0]);o=next(o for o in v22model.operations(1,pol['index']) if v22model.expected(o['n'],pol['kind']) and o['n']!=5)
        r,out=self.run_analysis([1],flip={1:(1,o['i'])})
        self.assertEqual(r['total']['wrongful_deny'],1)
        rows=list(csv.DictReader((out/'divergences.csv').read_text().splitlines()))
        self.assertEqual(len(rows),1);self.assertEqual((rows[0]['generation'],rows[0]['status'],rows[0]['variant']),('1','wrongful_deny',str(o['n'])))

    def test_exact_interval(self):
        sys.path.insert(0,str(here));import eanalyze
        lo,hi=eanalyze.cp_interval(0,10000);self.assertEqual(lo,0.0);self.assertAlmostEqual(hi,0.000368,places=5)
        lo,hi=eanalyze.cp_interval(5,100);self.assertAlmostEqual(lo,0.0164,places=3);self.assertAlmostEqual(hi,0.1128,places=3)
        self.assertEqual(eanalyze.cp_interval(10,10)[1],1.0)

if __name__=='__main__':unittest.main()
