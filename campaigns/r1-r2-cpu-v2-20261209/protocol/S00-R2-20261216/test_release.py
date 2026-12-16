from analysis_s import wilson
import os,tempfile,unittest,subprocess,sys
from close_s import *
class Release(unittest.TestCase):
    def test_release_history(self):release(Q2)
    def test_no_old_closure(self):
        with self.assertRaises(ValueError):reconcile(Q2,Path('.'))
    def test_would_not_qualify_missing_challenges(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(FileNotFoundError):challenge(Path(d),False)
    def test_prepared_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            c=Path(tmp)/'campaign'
            r=c/'experiments/S'/ID
            generate(r)
            prior=HERE.parents[1]
            (c/'qcpu').symlink_to(prior/'qcpu')
            (c/'scripts').symlink_to(prior/'scripts')
            (c/'experiments/T').symlink_to(prior/'experiments/T')
            (c/'protocol').symlink_to(prior/'protocol')
            e=dict(os.environ,PYTHONPATH=os.pathsep.join(map(str,[HERE,prior/'qcpu/cloud'])),R=str(Path(tmp)/ID),P_SESSION='offline-only',QCPU_BIN=tmp,QCPU_LAB=tmp)
            subprocess.run([sys.executable,'-B','-c','import run, controls, verify, verify_issuer, controller;assert run.images["baseline-agent"]==controller.AGENTS["baseline"] and run.here.name==controller.ID'],cwd=r,check=True,env=e)
    def test_generated_separation(self):
        self.assertNotEqual(get(Q2/'leaf.json')['digest'],AGENTS['baseline'])
        self.assertNotEqual(get(Q2/'images.json')['baseline-agent'],AGENTS['baseline'])
        self.assertEqual(get(Q2/'images.json')['revision-agent'],AGENTS['revision'])
    def test_all_120_are_new(self):
        old={r['slot'] for r in rows(Q2/'ledger.jsonl')}
        self.assertTrue(old.isdisjoint(p['slot'] for p in roster()))
    def test_published_qualified_alone_insufficient(self):
        with self.assertRaises(ValueError):ledger_state(rows(Q2/'ledger.jsonl'),roster())
    def test_config_stats(self):
        self.assertEqual(wilson(0,0),(None,None))
        self.assertAlmostEqual(wilson(0,30)[1],.11351339317)
        self.assertAlmostEqual(wilson(30,30)[0],.88648660683)
