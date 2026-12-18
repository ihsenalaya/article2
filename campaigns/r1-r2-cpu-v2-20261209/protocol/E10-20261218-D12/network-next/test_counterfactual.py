import unittest
from counterfactual import *
class Compare(unittest.TestCase):
 def setUp(self):
  ctx=dict(session='offline',uid='fake')
  raw=canonical(dict(lot=4,marker='synthetic'))
  tip=dict(subject=sha(canonical(ctx)),sha256='a'*64,sequence=12,signature_verified=True,valid=True,
  authorized_and_compliant=False,authorizationState='authorized',conformance='violation',
  lossUnknown=False,eventsDroppedSinceLastEvidence=0)
  self.kw=dict(context=ctx,request_bytes=raw,received_sha256=sha(raw),decision_time_s=1797620000,
               post_T=tip,premises={k:True for k in PREMISES})
 def test_cause(self):
  out=compare(**self.kw)
  r,s=out['replay_with_T'],out['counterfactual']
  self.assertFalse(r['would_grant']);self.assertTrue(s['would_grant'])
  self.assertEqual({k for k in r if r[k]!=s[k]},{'require_T','would_grant'})
  self.assertFalse(r['wrapped'] or r['delivered'] or s['delivered'] or s['wrapped'])
 def test_contrary(self):
  self.kw['post_T'].update(authorized_and_compliant=True,conformance='conform')
  self.assertTrue(all(v['would_grant']for v in compare(**self.kw).values()))
 def test_all_other_conditions_remain(self):
  for key in PREMISES:
   args=dict(self.kw,premises=dict(self.kw['premises'],**{key:False}))
   self.assertTrue(all(not v['would_grant']for v in compare(**args).values()))
 def test_request_or_context_drift(self):
  for key,x in [('received_sha256','8'*64),('context',{}),('decision_time_s',False)]:
   self.assertRaises(ValueError,compare,**dict(self.kw,**{key:x}))
 def test_missing(self):
  self.assertRaises(ValueError,compare,**dict(self.kw,premises={}))
 def test_loss_invalid_or_revoked(self):
  for k,v in [('valid',False),('lossUnknown',True),('eventsDroppedSinceLastEvidence',1),
              ('authorizationState','revoked'),('signature_verified',False),('sequence',True)]:
   self.assertRaises(ValueError,compare,**dict(self.kw,post_T=dict(self.kw['post_T'],**{k:v})))
 def test_wrong_lot(self):
  raw=canonical(dict(lot=3))
  self.assertRaises(ValueError,compare,**dict(self.kw,request_bytes=raw,received_sha256=sha(raw)))
if __name__=='__main__':unittest.main()
