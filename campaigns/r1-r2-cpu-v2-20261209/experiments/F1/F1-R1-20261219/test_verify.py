"""Cross-check F1 acquisition invariants without a VM."""
import copy, json, os, struct, tempfile, unittest
from pathlib import Path
import verify, plan

class Replay(unittest.TestCase):
    def setUp(self):
        self.command=dict(cell={'variant':'inherited'},generator_pid=185,cgroup_id=274,
            cgroup_path='/rg-f1-test',argv=['/var/tmp/rg-f1/bin/generator','--variant=inherited','--n=2000'],
            begin_ns=1,end_ns=300,exit=0,before={'stamp':{'end_ns':1}},after={'stamp':{'mono_ns':310}})
        self.g=dict(variant='inherited',n=2000,attempted=2000,completed=2000,errors=0,
            pid=185,cgroup_id=274,cgroup_path='/rg-f1-test',child_pids=list(range(200,2200)),
            target='/bin/true',clock='CLOCK_MONOTONIC',concurrency=1,go_version=verify.builds()['go'],
            start_ns=20,end_ns=250,wall_ns=230,before=dict.fromkeys(verify.FIELDS,10),
            after=dict.fromkeys(verify.FIELDS,12),**dict.fromkeys(verify.FIELDS,2))
    def event(self,ts=22,cg=274,pid=200):
        rec=struct.pack('<QQIIBBB9x256s4x',cg,ts,pid,pid,1,2,0,b'/bin/true')
        self.command['event_count']=1
        self.command['event_sha256']=verify.sha(rec)
        return rec
    def test_in_window(self):
        counts,paths=verify.parse_events(self.event(),self.g,self.command)
        self.assertEqual(counts['exec'],1)
        self.assertEqual(paths[0]['path'],'/bin/true')
    def test_outside_window(self):
        self.assertEqual(verify.parse_events(self.event(250),self.g,self.command)[1],[])
    def test_event_binding(self):
        for x in [dict(cg=275),dict(pid=199),dict(ts=350)]:
            with self.assertRaises(ValueError):
                verify.parse_events(self.event(**x),self.g,self.command)
    def test_raw_usage(self):
        verify.workload(self.g,self.command)
        for k in verify.FIELDS:
            g=copy.deepcopy(self.g)
            g['after'][k]+=1
            with self.assertRaises(ValueError):verify.workload(g,self.command)
    def test_env(self):
        for k in ['variant','cgroup_id','wall_ns','pid','target','clock','go_version']:
            with self.assertRaises(ValueError):verify.workload({**self.g,k:None},self.command)
    def test_errors_are_outcomes(self):
        self.g.update(completed=1999,errors=1,failure='child_execution')
        self.command.update(exit=1)
        self.assertEqual(verify.workload(self.g,self.command)['errors'],1)
    def test_nonmonotone_percpu(self):
        a=[[3]*8 for i in range(4)]
        b=copy.deepcopy(a)
        b[0][0]=0
        b[0][1]=100
        with self.assertRaises(ValueError):verify.diff(a,b)
    def test_order(self):
        self.assertEqual(len(list(plan.roster())),240)
        for n in range(1,31):
            self.assertCountEqual(plan.order(n),verify.selection('profile',0))
    def test_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as work:
            fn=Path(work)/'tmp.json'
            fn.write_text('{"value":0,"value":1}',encoding='utf8')
            with self.assertRaises(ValueError):verify.get(fn)
