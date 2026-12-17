import tempfile,unittest,os
from arm_scope import *
class T(unittest.TestCase):
    def setUp(self):
        w=tempfile.TemporaryDirectory();self.addCleanup(w.cleanup)
        self.path=Path(w.name)/ID;self.path.mkdir()
        for role in ROLES:commit(self.path.parent/(role+'.new.json'),{'properties':{'vmId':'vm-'+role}})
        self.x=Provider(self.path)
        self.x.arm=lambda role,op,t: self.calls.append((role,op))
        self.calls=[]
        self.record=dict(id=ID,reservation_id='lease1',identities=identities(self.path.parent))
        for f in ('owner','reservation'):commit(self.path/(f+'.json'),self.record)
    def test_scoped(self):
        r='runtimeguard-worker-a'
        for token,role,ident in [('other',r,'vm-'+r),('lease1',r,'wrong'),('lease1','runtimeguard-worker-b',None)]:
            self.assertRaises(ValueError,self.x.deallocate,token,role,ident)
        self.assertEqual(self.calls,[])
        self.x.deallocate('lease1',r,opaque('vm-'+r))
        self.assertEqual(self.calls,[(r,'release')])
        self.assertEqual(get(self.path/'releasing')['reservation_id'],'lease1')
    def test_progress(self):
        commit(self.path/'latest',{'sha':'git-recheck'})
        self.assertEqual(self.x.acquisition_sequence(),0)
        (self.path/'steps').mkdir()
        commit(self.path/'steps/one.done',dict(stage='simulation'))
        self.assertEqual(self.x.acquisition_sequence(),1)
    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):commit(self.path/'owner.json',{})
        self.assertEqual(self.x.owner(),'lease1')
    def test_closed(self):
        (self.path/'finished').touch()
        self.assertRaises(ValueError,self.x.reserved,'lease1')
    def test_views(self):
        self.assertRaises(ValueError,self.x.save_views,'lease1',{'runtimeguard-worker-a':'PowerState/deallocated'})
        self.x.save_views('lease1',{r:'PowerState/deallocated' for r in ROLES})
        self.assertEqual(len(list(self.path.glob('views-*'))),1)
