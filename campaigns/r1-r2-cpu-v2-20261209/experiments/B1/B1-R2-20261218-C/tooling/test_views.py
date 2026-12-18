from views import state,await_all
import unittest
class View(unittest.TestCase):
    def run_path(self,rows):
        self.log=[]
        now=[0]
        def pause(s):now[0]+=s
        return await_all(lambda:{'worker':'PowerState/running','pilot':state(rows.pop(0))},self.log.append,clock=lambda:now[0],pause=pause,timeout=48)
    def test_updating(self):
        results=self.run_path([['PowerState/starting']]+[[]]*12+[['PowerState/running']])
        self.assertEqual(len(self.log),14)
        self.assertEqual(results['pilot'],'PowerState/running')
    def test_missing(self):
        self.assertRaises(TimeoutError,self.run_path,[[]]*17)
    def test_ambiguous(self):
        self.assertRaises(ValueError,state,['PowerState/running','PowerState/deallocated'])
    def test_no_provisioning_fallback(self):
        self.assertRaises(ValueError,state,['ProvisioningState/succeeded'])
