import os,json,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
from bridge import send,bind,claim,disarm
class Boundary(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.h=Path(d.name); self.p=self.h/'bridge';self.p.mkdir()
        t=dict(id='fixture',identities={'a':'expected'},roles={'a':'test'},clock_origin={'tick_ns':1},
               reservation_id='test',absolute_deadline_ns=1000000000,approved_seconds=1200)
        send(self.h,'reservation.json',t)
        send(self.p,'enrollment.json',t)
        self.t=t
        p=patch.dict(os.environ,{'OWNERBRIDGE':str(self.p)})
        p.start(); self.addCleanup(p.stop)
    def test_owner(self):
        send(self.p,'outer-bound',dict(lease='test',pid=10))
        bind(self.h,self.t)
        self.assertRaises(ValueError,claim,'b','test','expected')
        self.assertRaises(ValueError,claim,'a','other','expected')
        self.assertRaises(ValueError,claim,'a','test','changed')
        claim('a','test','expected')
        self.assertRaises(ValueError,claim,'a','test','expected')
        self.assertRaises(ValueError,bind,self.h,self.t)
        send(self.h,'finished',dict(views={'a':'PowerState/deallocated'},utc='time'))
        disarm(self.h)
        self.assertTrue((self.p/'confirmed.json').exists())
    def test_refuse_stopped(self):
        send(self.h,'finished',dict(views={'a':'PowerState/stopped'},utc='time'))
        self.assertRaises(ValueError,disarm,self.h)
    def test_wrong_owner(self):
        send(self.p,'outer-bound',dict(lease='other',pid=10))
        self.assertRaises(ValueError,bind,self.h,self.t)
