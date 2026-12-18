"""Local deterministic checks, with disposable synthetic keys and reports."""
import unittest,sys,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'H100-R3-20261217'))
from common import *
from bridge import authorize_box,evaluate_chain
from native import sha,assess,countersign_bytes,check_companion
from matrix import orders
class Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k=ec.generate_private_key(ec.SECP256R1())
        cls.point=cls.k.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint).hex()
        cls.r=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        self.ctx=dict(Decision=nonce(),Policy=nonce(),Cgroup='123',UID='pod',Node='node',Generation=2,
                      ID=nonce(),Nonce=nonce(),GPU='simulated',Assignment=nonce(),Recipient=sha(raw(pub(self.r))))
        self.en=dict(session=self.ctx,binding=nonce(),challenge=nonce(),evidence=nonce())
        self.s=dict(policyGeneration=2,decisionHash=self.ctx['Decision'],policyHash=self.ctx['Policy'],podUID='pod',
                    cgroupID='123',evidenceMode='real',evidenceSequence=41,trustBinding=self.en['binding'],
                    authorizationState='authorized',conformance='conform',lastHeartbeat=100,
                    signature=dict(issuedAt=100,expiresAt=700))
        self.raw=canon(dict(spec=dict(nodeName='node'),status=self.s))
        self.q=dict(session=self.ctx['ID'],nonce=nonce(),sequence=1,lot=4,arm='guard',box_digest=nonce())
        self.sig=b64(self.k.sign(countersign_bytes(self.en,self.raw,self.q),ec.ECDSA(hashes.SHA256())))
        self.pop=b64(self.r.sign(canon(self.q),pss(),hashes.SHA256()))
        self.verdict=dict(valid=True,signature_verified=True,authorized_and_compliant=True)
    def verify(self,**changes):
        args=dict(enrollment=self.en,point=self.point,recipient=pub(self.r),q=self.q,pending=self.q,
                  report_bytes=self.raw,signature=self.sig,pop=self.pop)
        return check_companion(**(args|changes))
    def test_distinct_counters(self):
        self.assertEqual(self.verify(),digest(self.q))
    def test_other_lot_new_possession(self):
        q=dict(self.q,lot=5)
        with self.assertRaises(InvalidSignature):self.verify(q=q,pending=q,pop=b64(self.r.sign(canon(q),pss(),hashes.SHA256())))
    def test_recipient(self):
        with self.assertRaises(ValueError):self.verify(recipient=pub(self.k))
    def test_stale_nonce(self):
        with self.assertRaises(ValueError):self.verify(pending=dict(self.q,nonce=nonce()))
    def test_proof_of_possession(self):
        with self.assertRaises(InvalidSignature):self.verify(pop=b64(bytes(256)))
    def test_invalid_signature(self):
        with self.assertRaises(InvalidSignature):self.verify(signature=b64(b'bad'))
    def test_changed_evidence(self):
        with self.assertRaises(InvalidSignature):self.verify(report_bytes=self.raw+b' ')
    def test_changed_gpu(self):
        self.ctx['GPU']='other'
        with self.assertRaises(InvalidSignature):self.verify()
    def test_identity(self):
        for k in ('UID','Node','Cgroup','Generation','Decision','Policy'):
            with self.subTest(field=k),self.assertRaises(ValueError):
                self.verify(enrollment=dict(self.en,session=self.ctx|{k:'other'}))
    def test_freshness(self):
        self.assertEqual(assess(self.s,self.verdict,115),'T.conforming')
        for ts in (99,116):self.assertEqual(assess(self.s,self.verdict,ts),'T.stale')
    def test_verdict(self):
        for field in self.verdict:
            self.assertNotEqual(assess(self.s,dict(self.verdict,**{field:False}),101),'T.conforming')
        for fields,why in [({'authorizationState':'revoked'},'T.inactive'),({'conformance':'violation'},'T.violation'),
                           ({'eventsDroppedSinceLastEvidence':1},'T.incomplete'),({'lossUnknown':True},'T.incomplete')]:
            self.assertEqual(assess(self.s|fields,self.verdict,101),why)
    def test_chain(self):
        p=dict(report_sequence=5,previous_digest=nonce())
        t=dict(p,report_sequence=7,dropped=0,loss_unknown=False)
        evaluate_chain(p,t)
        for fields in [dict(previous_digest=nonce()),dict(report_sequence=5),dict(dropped=1),dict(loss_unknown=True)]:
            with self.assertRaises(ValueError):evaluate_chain(p,t|fields)
    def test_denial_never_unwraps(self):
        for reason in ('D.revoked','T.violation'):
            denial=dict(id=digest(self.q),delivered=False,verdict=dict(valid=True,authorized_and_compliant=False,reason=reason))
            self.assertEqual(authorize_box(denial,self.q,None,None),[])
            with self.assertRaises(ValueError):authorize_box(denial|{'wrapped':'unexpected'},self.q,None,None)
    def test_ciphertext_commitment(self):
        reply=dict(id=digest(self.q),delivered=True,verdict=self.verdict|dict(reason='grant'),wrapped='test')
        with self.assertRaisesRegex(ValueError,'ciphertext substitution'):
            authorize_box(reply,self.q,None,{'4':dict(aad={'batch':4},data='substituted')})
    def test_balance(self):
        order=list(orders())
        self.assertEqual(len(order),64)
        first=[x for x in order if x[3]==0 and x[4]=='guard']
        self.assertEqual([sum(x[1]==i for x in first) for i in range(4)],[1,5,5,5])
        for lot in range(1,11):
            self.assertEqual({x[4] for x in order if x[0]=='main' and x[2]==lot and x[3]==0},{'control','guard'})
if __name__=='__main__':unittest.main(verbosity=2)
