"""Positive lifecycle bookkeeping and attribution. Synthetic records only."""
import unittest
import design as d
import replay
import assessment


def fixture():
    pairs=d.roster()
    states=[dict(uid=i,cid=i+200) for i in range(80)]
    details=[dict(uid=i,token_sha256=i,decision_uid=i,policy_uid=i,report_uid=i) for i in range(40)]
    return pairs,states,details


class ReplayTest(unittest.TestCase):
    def test_completeness(self):
        replay.coverage(*fixture())
        p,s,r=fixture()
        for bad in (p[:-1],p[:-1]+[p[0]]):
            with self.assertRaises(ValueError):
                replay.coverage(bad,s,r)
        with self.assertRaises(ValueError):
            replay.coverage(p,s[:-1],r)
        with self.assertRaises(ValueError):
            replay.coverage(p,s,r[:-1]+[r[0]])

    def test_identity_read_and_rejected_policy_are_independent(self):
        a=dict(name="a",namespace="ns",worker=d.A,uid="1",cid="c1",boot="A",leaf=12,rep=1,
               allowed=True,policy_active=False,policy_uid="p1",linked=False)
        b=dict(a,uid="2",cid="c2",worker=d.B,boot="B",policy_uid="p2")
        req=d.request("runtimeguard","move","study","123456789abc")
        p=assessment.pair(req,a,b)
        self.assertTrue(p["identity"] and p["allowed_pair"])
        self.assertFalse(p["policy_pair"] or p["linked_pair"])
        self.assertFalse(assessment.pair(req,a,dict(b,cid="c1"))["identity"])
        self.assertFalse(assessment.pair(req,a,dict(b,allowed=False))["allowed_pair"])
        self.assertIsNone(p["observed_pair"])

    def test_first_complete_snapshot(self):
        req=d.request("runtimeguard","same","pilot","123456789abc")
        n,=req["names"]
        s=dict(side="first",elapsed_ns=40_000_000_000,
            reports={n:dict(status=dict(signature={"signature":"present"},evidenceSequence=3))},
            policies={n:dict(status=dict(observedGeneration=1,decision="rejected"))})
        polls=[dict(s,elapsed_ns=s["elapsed_ns"]-1),s]
        self.assertEqual(replay.selected(req,"first",s,polls),2)
        later=dict(s,elapsed_ns=s["elapsed_ns"]+1)
        with self.assertRaises(ValueError):
            replay.selected(req,"first",later,polls+[later])
        with self.assertRaises(ValueError):
            replay.selected(req,"first",s,[dict(s,reports={})])

    def test_current_identity_for_event(self):
        req=d.request("tetragon","same","pilot","123456789abc")
        n,=req["names"]
        pod=dict(name=n,namespace=req["namespace"],uid="new",container=dict(name="workload",id="new-cid"))
        row=dict(node_name=d.A,process_lsm=dict(process=dict(pod=pod),function_name="file_open",
                                                policy_name="d1-"+req["id"]))
        def hit(uid,cid):
            return assessment.match_event(row,req,d.A,n,uid,cid)
        self.assertTrue(hit("new","new-cid"))
        self.assertFalse(hit("old","old-cid"))
        self.assertFalse(hit("new","old-cid"))
        self.assertFalse(hit("old","new-cid"))

    def test_zero_and_inapplicable(self):
        self.assertEqual(replay.count([dict(x=False)],"x"),0)
        self.assertIsNone(replay.count([dict(x=None)],"x"))
