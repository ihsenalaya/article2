import os,copy,unittest
from pathlib import Path
from arm_scope import get
from startup_check import stable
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
