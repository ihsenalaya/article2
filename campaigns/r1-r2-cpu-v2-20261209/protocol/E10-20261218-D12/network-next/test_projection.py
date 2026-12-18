import json,sys,unittest
from pathlib import Path
from projection import enrich,check_hash
from counterfactual import canonical,sha
sys.path.insert(0,str(Path(__file__).parent/'review'))
import test_check as fixture
class Pipeline(unittest.TestCase):
 def setUp(self):
  self.f=fixture.Review()
  self.f.setUp()
  self.rows=self.f.rows
 def bind(self,p):
  q=canonical(dict(lot=4,synthetic=p['slot']))
  b=p['broker']; del b['inputs_sha256'],b['evaluator_sha256'],p['counterfactual']
  b['request_sha256']=b['id']=b['receipt_id']=p['receipt']['id']=sha(q)
  return q
 def test_matrix(self):
  for key,p in self.rows.items():
   q=self.bind(p)
   row,replay=enrich(p,q,check_hash())
   self.assertNotIn('counterfactual',p)
   self.assertFalse(replay['would_grant'])
   self.assertTrue(row['counterfactual']['would_grant'])
   self.assertFalse(row['counterfactual']['delivered'])
   self.rows[key]=row
  result=self.f.run_review()
  self.assertEqual((result['complete_projections'],result['expected_chains']),(10,10))
  self.assertFalse(result['independently_hardware_validated'])
 def test_wrong_bytes(self):
  q=self.bind(self.f.row)
  self.assertRaises(ValueError,enrich,self.f.row,q+b' ',check_hash())
 def test_drift(self):
  q=self.bind(self.f.row)
  self.assertRaises(ValueError,enrich,self.f.row,q,'f'*64)
 def test_preserve_disagreement(self):
  q=self.bind(self.f.row)
  self.f.row['broker'].update(reason='grant',delivered=True,wrapped=True)
  result,replay=enrich(self.f.row,q,check_hash())
  self.assertTrue(result['broker']['delivered'])
  self.assertFalse(replay['would_grant'])
if __name__=='__main__':unittest.main()
