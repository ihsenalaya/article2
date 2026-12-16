import unittest,json
from audit_reader_v2 import read_event
from sc09_source import validate_pair
from test_source import event,ctx,load
class Handle(unittest.TestCase):
    def test_noop_is_never_success(self):
        e=event(True)
        e['responseObject']['metadata']['resourceVersion']='15'
        b=read_event(json.dumps(e).encode(),ctx,3)
        self.assertTrue(b['no_change'])
        self.assertRaises(ValueError,validate_pair,load(event(False)),b,dict(observer_ns=2,uid='uid1',rv='12'))
        e['responseObject']['metadata']['uid']='different'
        self.assertRaises(ValueError,read_event,json.dumps(e).encode(),ctx,3)
    def test_regression(self):
        e=event(True)
        e['responseObject']['metadata']['resourceVersion']='14'
        self.assertRaises(ValueError,read_event,json.dumps(e).encode(),ctx,3)
