"""Offline regression tests. No cluster, external service, or hardware required."""
import copy,json,tempfile,unittest,os
from pathlib import Path
from unittest.mock import patch
from common import ec,sign_ec,pub,nonce,InvalidSignature,load
import review,analysis,run_kind,h0,binding,archive
BASE=Path(__file__).resolve().parents[2]/'experiments'/'HCPU'/Path(__file__).resolve().parent.name
class Envelope(unittest.TestCase):
    def setUp(self):
        self.k=ec.generate_private_key(ec.SECP256R1())
        self.c={field:nonce() for field in binding.FIELDS}
        self.c.update(cgroup=7,generation=3,t_pub=pub(self.k))
        self.q=dict(session=self.c['session'],nonce=nonce(),lot=1,sequence=1)
        self.t=b'original bytes'
        self.report=dict(rc=0,evidence_sha256=binding.sha256(self.t),result=dict(valid=True,authorized_and_compliant=True))
        self.sig=sign_ec(self.k,binding.payload(self.c,self.q,self.t))
    def evaluate(self,seen=None):
        return binding.reconcile(self.c,self.q,self.t,self.sig,self.report,1,seen if seen is not None else set())
    def test_no_hardware_authorization(self):
        r=self.evaluate()
        self.assertTrue(r['native_positive'])
        self.assertFalse(r['may_release'] or r['hardware_verified'])
    def test_negative_flags(self):
        for a,b in [(False,True),(True,False),(False,False)]:
            self.report['result']=dict(valid=a,authorized_and_compliant=b)
            self.assertFalse(self.evaluate()['native_positive'])
    def test_nonce_reuse(self):
        used=set()
        self.evaluate(used)
        with self.assertRaises(ValueError):self.evaluate(used)
    def test_bound_fields(self):
        for key in ['uid','node','recipient','d_hash','p_hash','gpu_uuid','device_assignment','ak_certificate',
                    't_certificate','quote','pcr_policy','snp_report','nvidia_report','model','challenge','image']:
            with self.subTest(key=key),patch.dict(self.c,{key:nonce()}):
                with self.assertRaises(InvalidSignature):self.evaluate()
    def test_preissue(self):
        self.q['lot']=2
        with self.assertRaises(InvalidSignature):self.evaluate()
    def test_tamper(self):
        self.t+=b' '
        with self.assertRaises(InvalidSignature):self.evaluate()
    def test_missing_quote(self):
        del self.c['quote']
        with self.assertRaises(ValueError):self.evaluate()
class Hardware(unittest.TestCase):
    def setUp(self):
        self.a=dict(engine='transformers',cuda='test',gpu='H100 TEST',versions=dict(torch='test',transformers='test'),
                    token_ids=[[1],[2],[3]],labels=['A','B','C'])
        self.b=dict(self.a,engine='vllm')
    def test_agreement_not_attestation(self):
        self.assertFalse(h0.compare(self.a,self.b)['hardware_binding_verified'])
    def test_engine_mismatch(self):
        for key,value in [('gpu','other'),('cuda','other'),('token_ids',[[1],[2],[4]]),('labels',['A','B','B'])]:
            with self.assertRaises(ValueError):h0.compare(self.a,dict(self.b,**{key:value}))
    def test_absent_weights(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):h0.verified_model(Path(d),analysis.read(review.HERE/'inputs.json')['model'])
    def test_corrupt_weights(self):
        with tempfile.TemporaryDirectory() as d:
            x=Path(d)/'a.safetensors'
            x.write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError,'shard digest'):
                h0.verified_model(Path(d),dict(files=[dict(name=x.name,sha256='0'*64,size=5)]))
class ModelAdapter(unittest.TestCase):
    def setUp(self):
        import model_adapter
        self.classify=model_adapter.classify
        self.ids=[nonce() for _ in range(10)]
        self.batch=[dict(id=k,text='PRIVATE FIXTURE') for k in self.ids]
    def test_application(self):
        rows=self.classify(self.batch,self.ids,lambda _:('A',32,[32],-0.1))
        self.assertEqual(len(rows),10)
        self.assertEqual([x['id'] for x in rows],self.ids)
        self.assertNotIn('PRIVATE FIXTURE',str(rows))
    def test_failed_predictions(self):
        for result in [('D',12,[35],-1),('A',12,[32],float('nan')),('A',4096,[32],-1),('B',14,[],-1)]:
            with self.assertRaises(ValueError):self.classify(self.batch,self.ids,lambda _:result)
    def test_batch_substitution(self):
        with self.assertRaises(ValueError):self.classify(self.batch,list(reversed(self.ids)),None)
    def test_no_default_hardware(self):
        import model_adapter
        with patch.dict(os.environ,{'RG_AUTHORIZED_PHASE':'HCPU'}):
            with self.assertRaisesRegex(ValueError,'E10 disabled'):model_adapter.Engine('unused')
class Lifecycle(unittest.TestCase):
    def test_budget(self):
        self.assertFalse(run_kind.expired(0,1799,1799,1800,1800))
        for mono,now in [(1800,1),(1,1800),(-1,0),(1800,-5)]:
            self.assertTrue(run_kind.expired(0,mono,now,1800,1800))
    def test_watchdog(self):
        with tempfile.TemporaryDirectory() as d:
            lease=Path(d)/'lease'
            lease.write_text(json.dumps(dict(mono=0,deadline=0,maximum=1,owner='this')))
            with patch.object(run_kind,'owner',lease),patch.object(run_kind,'local') as local,patch.object(run_kind,'close') as close,patch.object(run_kind,'Path',side_effect=lambda n: Path(d)/n):
                local.return_value='unrelated'
                run_kind.watch(lease)
                close.assert_not_called()
                local.return_value='this'
                run_kind.watch(lease)
                close.assert_called_once()
    def test_existing_run(self):
        with self.assertRaises(ValueError):run_kind.run(BASE)
    def test_export(self):
        for key in ['text','source_id','wrapped','secret','private_key']:
            with self.assertRaises(ValueError):archive.inspect({'body':[{key:'hidden'}]})
class Rehearsal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out=BASE/'kind'
        cls.data=analysis.rows(cls.out/'work.jsonl')
    def test_full_replay(self):
        products=review.products(self.out)
        for k,v in products.items():self.assertEqual(v,(BASE/k).read_bytes())
        self.assertFalse(json.loads(products['summary.json'])['hardware_qualified'])
    def test_original_diagnostics(self):
        d=BASE/'diagnostics'
        with self.assertRaises(ValueError):analysis.audit(d/'attempt1')
        with self.assertRaises(InvalidSignature):analysis.audit(d/'attempt2')
        self.assertEqual(analysis.audit(d/'attempt3')['functional'],240)
        partial=d/'attempt4'
        self.assertEqual(len(list(partial.glob('recreate-*.json'))),7)
        self.assertFalse((partial/'done.json').exists())
        self.assertTrue(review.read(partial/'closure.json')['kind_removed'])
    def test_reject_duplicate_case(self):
        with self.assertRaises(ValueError):review.reconcile(self.data+[next(x for x in self.data if x['event']=='result')])
    def test_wrong_signed_field(self):
        r=copy.deepcopy(self.data)
        next(x for x in r if x['event']=='attempt')['t']['generation']+=1
        with self.assertRaises(ValueError):review.verify_fields(r)
    def test_duplicate_nonce(self):
        r=copy.deepcopy(self.data)
        a,b=[x for x in r if x['event']=='attempt'][:2]
        b['query']['nonce']=a['query']['nonce']
        with self.assertRaises(ValueError):review.verify_fields(r)
    def test_missing_receipt(self):
        operations=[x for x in self.data if x['event']=='kernel_fixture']
        records=review.rows(self.out/'witness.jsonl')
        records.remove(next(x for x in records if x['event']=='received'))
        with patch.object(review,'rows',return_value=records):
            with self.assertRaises(ValueError):review.witness(self.out,operations)
    def test_altered_order(self):
        r=copy.deepcopy(self.data)
        next(x for x in r if x['event']=='cost')['position']=1
        with self.assertRaises(ValueError):review.check_cost(r)
    def test_lost_grant(self):
        r=self.data.copy()
        r.remove(next(x for x in r if x['event']=='attempt' and x['query']['purpose']=='cost'))
        with self.assertRaises(ValueError):review.check_cost(r)
    def test_lot_absent(self):
        with self.assertRaises(ValueError):analysis.interval({i:[0]*30 for i in range(1,10)})
    def test_no_decryption_inference(self):
        obs=review.read(self.out/'resilience.json')
        obs['connection_loss']['observed_decryption']=False
        with patch.object(review,'read',return_value=obs):
            with self.assertRaises(ValueError):review.loss(self.out,obs['receipt']['live_uid'])
if __name__=='__main__':unittest.main(verbosity=2)
