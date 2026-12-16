import os,copy,unittest
from pathlib import Path
from arm_scope import get
from startup_check import stable,transient
class Check(unittest.TestCase):
    def setUp(self):
        src=get(Path(os.environ['SR2_ARCHIVE'])/'restore-check.json')
        self.agent=src['agent']
        self.first=src['clean']
        self.second=copy.deepcopy(self.first)
        self.second.update(start=self.first['end']+1,end=self.first['end']+100)
        self.events=[]
    def run_checks(self,sequence):
        now=[0]
        def pause(s):now[0]+=s
        def read():
            item=sequence.pop(0)
            return item,self.agent,self.first['boot'],'simulated'
        return stable(read,self.events.append,clock=lambda:now[0],pause=pause,limit=15)
    def test_wait_then_stable(self):
        self.run_checks([None,None,self.first,self.second])
        self.assertEqual(len(self.events),4)
    def test_no_attachment(self):
        self.assertRaises(RuntimeError,self.run_checks,[None]*5)
    def test_loss(self):
        self.assertRaises(ValueError,self.run_checks,[self.first,None])
    def test_map_drift(self):
        self.second['maps']['net_rules']+=1
        self.assertRaises(ValueError,self.run_checks,[self.first,self.second])
    def test_residual(self):
        self.first['data']['net_rules'].append({'invalid':True})
        self.assertRaises(ValueError,self.run_checks,[self.first,self.second])

    def test_boot_time_traceback_from_stdin_is_transient(self):
        observed=b'  File "<stdin>", line 72, in <module>\n  File "<stdin>", line 15, in snapshot\nAssertionError\n'
        self.assertTrue(transient(observed))
        self.assertTrue(transient(b'AssertionError: len(progs)==3'))
    def test_other_read_errors_stay_fatal(self):
        self.assertFalse(transient(b'FileNotFoundError: /usr/sbin/bpftool'))
        self.assertFalse(transient(b'  File "<stdin>", line 40, in active\nValueError\n'))
        self.assertFalse(transient(b''))
