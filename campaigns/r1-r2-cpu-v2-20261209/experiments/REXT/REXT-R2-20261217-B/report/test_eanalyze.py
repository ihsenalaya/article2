"""Analysis of REXT on synthetic acquisitions. Run: python3 -B test_eanalyze.py"""
import csv,json,shutil,subprocess as sp,sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
ID='REXT-R2-20261217-B'

def revocation(sent=9000.0,after=0):
    return dict(first_refusal_sent_ms=sent,last_success_before_refusal_seen_ms=sent-100,patch_returned_ms=60.0,probes=95,probes_after_first_refusal=10,successes_after_first_refusal=after,successes_after_request_before_refusal=85)
def kernel(after=0):return dict(explicit_rules_after=after,configs_after={'1':[1,0,0,0,0,1],'2':[1,0,0,0,0,1]})
def sub(status,errno=0):return dict(observed='deny' if status=='refused' else 'allow',status=status,errno=errno,witness='w',note='')
def result(case,slot,refused=(),suspended=False):
    r=dict(slot=slot,case=case,outcome='complete',revocation=revocation(),kernel=kernel(),detail={},controls={},
           report=dict(sequence=1,authorization_state='revoked',seen_after_request_ms=20000.0,revoked_at_minus_request_ms=8000.0,valid=False,authorized_and_compliant=False,failed_checks=['policy-generation'],policy_generation=3,active_policy_generation=2),
           gate=dict(first_start_leaves=[11]))
    if case=='case4':
        r['subject']={op:sub('refused' if op in refused else 'not_refused',1 if op in refused else 0) for op in ('fd_read','fd_write','fd_send','fd_recv')}
        r['controls']={op:sub('refused',1) for op in ('new_read','new_connect','new_write')}
    elif case=='case5':
        r['subject']={op:sub('refused' if op in refused else 'not_refused',1 if op in refused else 0) for op in ('udp_send','tcp6_connect')}
        r['controls']={op:sub('refused',1) for op in ('new_read','new_connect','new_write')}
    elif suspended:
        r['outcome']='start_suspended'
        r['subject']={op:dict(observed='suspended',status='start_suspended',window_ms=None) for op in ('first_read','first_connect')}
        r['detail']=dict(new_cgroup_bound=True,new_cgroup_deny_override=True,started_after_restart=False)
        r['gate'].update(new_leaves=[12],new_leaves_released=[],provisional_denials_new=1,wrapper_hook_injected_for_restarted_container=True,kubelet_start_error=True)
    else:
        r['subject']={op:dict(observed='allow',status='not_refused',first_ok=True,first_errno=0,window_ms=7000.0+i,successes_before_first_refusal=270,all_successes=270,refusals=40,attempts=310,inconclusive=0) for i,op in enumerate(('first_read','first_connect'))}
        r['detail']=dict(new_cgroup_bound=True,new_cgroup_deny_override=True,started_after_restart=True)
    return r

def make(tmp,per_case=2,refused4=(),bad=None,suspended=False):
    y=tmp/'experiments'/'REXT'/ID;(y/'report').mkdir(parents=True);n=tmp/'protocol'/ID;n.mkdir(parents=True)
    shutil.copyfile(here/'eanalyze.py',y/'report'/'eanalyze.py')
    rows=[];k=0
    for b in range(per_case):
        for case in ('case4','case5','case3'):
            k+=1;slot='XT-%03d'%k
            rows.append(dict(slot=slot,block=b+1,version='revision',condition=case,mode='enforce',first_policy=1,count=1))
            a=y/'analysis'/slot;a.mkdir(parents=True)
            if bad and slot in bad:
                (a/'classification.json').write_text(json.dumps({'slot':slot,'class':'non_evaluable','reason':'baseline_failed','error':'x'}))
                continue
            (a/'classification.json').write_text(json.dumps({'slot':slot,'class':'evaluable','reason':'complete','error':None}))
            (a/'result.json').write_text(json.dumps(result(case,slot,refused4 if case=='case4' and b==0 else (),suspended)))
    with (n/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
    return y

class Analysis(unittest.TestCase):
    def run_analysis(self,**kw):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        y=make(Path(tmp.name),**kw);out=y/'out'
        sp.run([sys.executable,'-B',str(y/'report'/'eanalyze.py'),str(out)],check=True,capture_output=True)
        return json.loads((out/'results.json').read_text()),out
    def test_counts_and_tables(self):
        r,out=self.run_analysis()
        self.assertTrue(r['descriptive_only']);self.assertEqual(r['counts']['evaluable'],6)
        by={(x['case'],x['op']):x for x in r['by_operation']}
        self.assertEqual((by['case4','fd_read']['pods'],by['case4','fd_read']['not_refused'],by['case4','fd_read']['refused']),(2,2,0))
        self.assertEqual(by['case4','new_read']['refused'],2);self.assertEqual(by['case5','udp_send']['not_refused'],2)
        self.assertEqual(by['case3','first_read']['not_refused'],2)
        self.assertEqual(r['case3']['window_ms_read']['median'],7000.0);self.assertEqual(r['case3']['new_cgroup_bound'],2)
        self.assertEqual(r['timing']['successes_after_first_refusal_total'],0);self.assertEqual(r['timing']['pods'],6)
        self.assertEqual(len(list(csv.DictReader((out/'operations.csv').open()))),2*(4+3)+2*(2+3)+2*2)
        self.assertIn('| case4 | subject | fd_read | 2 | 0 | 2 |',(out/'table.md').read_text())
    def test_report_and_gate_are_summarized(self):
        r,out=self.run_analysis()
        q=r['report_summary']
        self.assertEqual((q['pods'],q['collected'],q['valid'],q['not_authorized'],q['generation_only'],q['first_start_released']),(6,6,0,6,6,6))
        self.assertEqual(q['seen_after_request_ms']['median'],20000.0)
        rows=list(csv.DictReader((out/'reports.csv').open()));self.assertEqual(len(rows),6);self.assertEqual(rows[0]['failed_checks'],'policy-generation')
        self.assertIn('Signed report that says revoked',(out/'table.md').read_text())
    def test_suspended_restart_is_counted_apart(self):
        r,out=self.run_analysis(suspended=True)
        by={(x['case'],x['op']):x for x in r['by_operation']}
        self.assertEqual((by['case3','first_read']['start_suspended'],by['case3','first_read']['refused'],by['case3','first_read']['not_refused']),(2,0,0))
        self.assertEqual(r['case3']['start_suspended'],2);self.assertEqual(r['case3']['window_ms_read']['n'],0)
        q=r['report_summary'];self.assertEqual((q['case3_new_leaves'],q['case3_new_leaves_released'],q['case3_hook_injected'],q['case3_kubelet_start_error']),(2,0,2,2))
    def test_refusal_is_counted(self):
        r,_=self.run_analysis(refused4=('fd_send',))
        by={(x['case'],x['op']):x for x in r['by_operation']}
        self.assertEqual((by['case4','fd_send']['refused'],by['case4','fd_send']['not_refused']),(1,1))
    def test_not_evaluable_position_is_reported_not_dropped(self):
        r,out=self.run_analysis(bad={'XT-001'})
        self.assertEqual((r['counts']['evaluable'],r['counts']['non_evaluable']),(5,1))
        self.assertEqual(r['counts']['per_case']['case4'],dict(planned=2,evaluable=1))
        self.assertIn('XT-001',(out/'slots.csv').read_text())
    def test_exact_interval(self):
        sys.path.insert(0,str(here));import eanalyze
        lo,hi=eanalyze.cp_interval(0,10);self.assertEqual(lo,0.0);self.assertAlmostEqual(hi,0.3085,places=3)
        lo,hi=eanalyze.cp_interval(10,10);self.assertAlmostEqual(lo,0.6915,places=3);self.assertEqual(hi,1.0)
        lo,hi=eanalyze.cp_interval(5,100);self.assertAlmostEqual(lo,0.0164,places=3);self.assertAlmostEqual(hi,0.1128,places=3)

if __name__=='__main__':unittest.main()
