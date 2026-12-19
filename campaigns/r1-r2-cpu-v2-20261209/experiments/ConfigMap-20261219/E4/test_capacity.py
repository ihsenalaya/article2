import base64
import json
import unittest

import capacity as c


def mock(size):
    return {'apiVersion':'v1', 'kind':'ConfigMap',
            'metadata':dict(name=c.NAME, namespace=c.NAMESPACE, uid='test', resourceVersion='1'),
            'data':{'sample':'x'*size}}


class TestAdmission(unittest.TestCase):
    def test_limit(self):
        for planned in (1, 2, 20, 40, 42, 63, 105, 126, 168):
            boundary = c.LIMIT - c.MARGIN - planned*c.PER_DECISION
            self.assertTrue(c.evaluate(mock(boundary), planned)['admitted'])
            self.assertFalse(c.evaluate(mock(boundary+1), planned)['admitted'])

    def test_full_before_recovery(self):
        self.assertFalse(c.evaluate(mock(1048488),1)['admitted'])
        self.assertTrue(c.evaluate(mock(228645),168)['admitted'])

    def test_no_sensitive_values(self):
        item=mock(1)
        item['data']['sample']='é'
        item['binaryData']={'raw':base64.b64encode(b'abc').decode()}
        result=c.evaluate(item,1)
        self.assertEqual(result['used_bytes'],5)
        self.assertNotIn('sample',json.dumps(result))
        self.assertNotIn('raw',json.dumps(result))

    def test_refuse_wrong_target_and_lost_history(self):
        x=mock(10)
        for k,v in (('namespace','default'),('name','other'),('uid',''),('deletionTimestamp','today')):
            with self.assertRaises(ValueError):
                c.evaluate(dict(x,metadata=dict(x['metadata'],**{k:v})),1)
        with self.assertRaises(ValueError):
            c.evaluate(dict(x,data={}),1)
        with self.assertRaises(ValueError):
            c.evaluate(dict(x,immutable=True),1)
        with self.assertRaises(ValueError):
            c.evaluate(x,0)

    def test_evidence_on_hold(self):
        evidence=[]
        def read(cmd):
            self.assertTrue(cmd.startswith('get configmap '))
            return json.dumps(mock(c.LIMIT))
        with self.assertRaisesRegex(ValueError,'insufficient'):
            c.check_capacity(read, lambda path, row:evidence.append(row), None, 1)
        self.assertFalse(evidence[0]['admitted'])

    def test_diagnostic_requires_matching_message(self):
        item=dict(type='Verified',status='False',reason='ReplayDetected')
        shot={'policies':{'p':{'status':{'conditions':[item]}}}}
        self.assertEqual(c.diagnostics(shot),dict(policies=1,replay_labels=1,size_errors=0))
        item['message']='ConfigMap "other" is invalid: []: Too long: must have at most 1048576 bytes'
        self.assertEqual(c.diagnostics(shot)['size_errors'],0)
        item['message']=item['message'].replace('other',c.NAME)
        self.assertEqual(c.diagnostics(shot)['size_errors'],1)
        item['reason']='StorageError'
        self.assertEqual(c.diagnostics(shot),dict(policies=1,replay_labels=0,size_errors=1))

    def test_pilot(self):
        passing=dict(identity=1,allowed_pair=1,policy_pair=1,linked_pair=1)
        c.verify_pilot(passing)
        for name in passing:
            with self.assertRaises(ValueError):
                c.verify_pilot(dict(passing,**{name:0}))


if __name__ == '__main__':
    unittest.main()
