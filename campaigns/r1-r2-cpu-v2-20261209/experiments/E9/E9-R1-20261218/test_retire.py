import unittest
from retire import eligible, digest

class ExpiredE9Only(unittest.TestCase):
    def setUp(self):
        self.ns='run-rgs-e9-012345abcdef'
        self.name=self.ns[4:]+'-007'
        decision=self.ns+'/'+self.name
        self.key='decision.'+digest(decision.encode())
        self.entry=dict(sourceNamespace=self.ns,sourceName=self.name,decisionID=decision,
                        decisionEpoch=1,decisionVersion=3,decisionNonce='test')
        self.proof={decision:dict(versions={(1,3,'test')},expires=100)}
    def test_expired_closed(self):
        self.assertTrue(eligible(self.key,self.entry,self.proof,161,set()))
    def test_exclude_unexpired_live_foreign(self):
        self.assertFalse(eligible(self.key,self.entry,self.proof,160,set()))
        self.assertFalse(eligible(self.key,self.entry,self.proof,171,{self.ns}))
        self.assertFalse(eligible(self.key,self.entry,{},171,set()))
        self.assertFalse(eligible('unrelated',self.entry,self.proof,171,set()))
        for key in ('decisionNonce','decisionID','sourceNamespace','sourceName','decisionVersion','decisionEpoch'):
            self.assertFalse(eligible(self.key,{**self.entry,key:'other'},self.proof,171,set()))
