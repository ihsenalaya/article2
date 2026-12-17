import os,unittest
from restore_scope import validate_state,get,Path
class Restored(unittest.TestCase):
    def setUp(self):
        src=Path(os.environ['SR2_ARCHIVE'])
        h=get(src/'restored.json')['config']
        x=get(src/'restore-check.json')
        self.obj=dict(initial=h['initial'],current=h['config'],runtimeclass=x['runtimeclass'],service_active=x['runtime']=='active',
            agent_restored=True,manager_restored=True,audit_restored=True,maps=x['clean'])
    def test_historical_map_and_config(self):
        validate_state(self.obj)
    def test_holds(self):
        for k in ('agent_restored','manager_restored','audit_restored','service_active','runtimeclass'):
            self.assertRaises(ValueError,validate_state,self.obj|{k:not self.obj[k]})
        self.assertRaises(ValueError,validate_state,self.obj|{'current':'changed'})
        self.obj['maps']['data']['net_rules'].append({'changed':True})
        self.assertRaises(ValueError,validate_state,self.obj)
