"""Synthetic clocks and files only. No acquisition or checkpoint is sent."""
from pathlib import Path
import tempfile
import unittest
import copy
import schedule as s


class Calendar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan=s.build_plan()
        cls.slots=[row["slot"] for row in cls.plan["slots"]]

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.p=self.root/"slot.db"
        self.origin=[100000,1000,"boot-a"]
        self.clock=self.origin.copy()
        self.receipt=self.root/"proof"
        self.receipt.write_text("test-only")
        self.kw=dict(reservation="synthetic",start_utc=100000,start_boot=1000,boot_id="boot-a",max_usd=21,
                     rate_usd_h=6.98,clock=lambda:tuple(self.clock))
        self.ledger=s.Ledger.create(self.p,self.plan,**self.kw)
        self.n=0

    def tearDown(self):
        self.ledger.close()
        self.temp.cleanup()

    def qualify(self):
        for name in s.GATES:
            self.ledger.qualify(name,self.receipt)

    def perform(self,idx,outcome="complete"):
        slot=self.slots[idx]
        token=self.ledger.reserve(slot,10)
        self.ledger.finish(slot,token,outcome,self.receipt)
        return token

    def confirm(self):
        self.n+=1
        self.receipt.write_text("receipt"+str(self.n))
        self.ledger.checkpoint(self.ledger.snapshot(),f"{self.n:040x}",self.receipt)

    def test_inventory(self):
        self.assertEqual(s.validate_plan(self.plan),s.artifact(Path(__file__).with_name("frozen.json")))
        counts=s.collections.Counter(x["phase"] for x in self.plan["slots"])
        self.assertEqual(counts,dict(functional=240,pilot=4,main=60,signature=1000))
        for what in ("duplicate","omission","switch","series"):
            other=copy.deepcopy(self.plan)
            slots=other["slots"]
            if what=="duplicate":slots[9]=slots[8]
            if what=="omission":slots.pop()
            if what=="switch":slots[240],slots[241]=slots[241],slots[240]
            if what=="series":other["series"]="other"
            with self.assertRaises(ValueError):
                s.validate_plan(other)

    def test_owner_crash_and_no_resubmission(self):
        self.qualify()
        token=self.ledger.reserve(self.slots[0],20)
        with self.assertRaises(FileExistsError):s.Ledger.create(self.p,self.plan,**self.kw)
        with self.assertRaises(OSError):s.Ledger.open(self.p,self.plan,"synthetic",clock=self.kw["clock"])
        self.ledger.close()
        with self.assertRaises(ValueError):s.Ledger.open(self.p,self.plan,"other",clock=self.kw["clock"])
        self.ledger=s.Ledger.open(self.p,self.plan,"synthetic",clock=self.kw["clock"])
        with self.assertRaises(ValueError):self.ledger.finish(self.slots[0],"bad","complete",self.receipt)
        for i in (0,1):
            with self.assertRaises(ValueError):self.ledger.reserve(self.slots[i],5)
        self.ledger.finish(self.slots[0],token,"adverse",self.receipt)
        with self.assertRaises(ValueError):self.ledger.finish(self.slots[0],token,"complete",self.receipt)
        self.assertEqual(self.ledger.status()["results"],{"functional.adverse":1})
        self.perform(1,"hold")
        with self.assertRaises(ValueError):self.perform(2)
        self.confirm()
        self.assertTrue(self.ledger.status()["hold"])

    def test_qualifications_and_deadline(self):
        with self.assertRaises(ValueError):self.perform(0)
        self.qualify()
        with self.assertRaises(ValueError):self.ledger.qualify("pilot_review",self.receipt)
        with self.assertRaises(ValueError):self.perform(1)
        with self.assertRaises(ValueError):self.ledger.reserve(self.slots[0],9999)
        self.clock[1]+=3000
        self.assertTrue(self.ledger.status()["export_due"])
        with self.assertRaises(ValueError):self.perform(0)
        self.confirm()
        self.perform(0)
        self.clock[0]-=50
        self.assertEqual(self.ledger.status()["elapsed_s"],3000)
        self.clock[2]="reboot"
        with self.assertRaises(ValueError):self.perform(1)

    def test_insufficient_cost(self):
        kw=dict(self.kw,max_usd=1)
        with self.assertRaises(ValueError):s.Ledger.create(self.root/"other",self.plan,**kw)
        alt=s.Ledger.create(self.root/"next",self.plan,**dict(self.kw,max_usd=3))
        self.assertAlmostEqual(alt.status()["usable_s"],3600*3/6.98-900)
        alt.close()

    def test_expired_result_preserved(self):
        self.qualify()
        nonce=self.ledger.reserve(self.slots[0],10)
        self.clock[0]+=11
        self.ledger.finish(self.slots[0],nonce,"complete",self.receipt)
        self.assertTrue(self.ledger.status()["hold"])
        self.assertEqual(self.ledger.status()["results"]["functional.complete"],1)

    def test_receipt_replay_and_incident(self):
        self.qualify()
        self.perform(0)
        snap=self.ledger.snapshot()
        self.confirm()
        with self.assertRaises(ValueError):self.confirm()
        self.perform(1)
        with self.assertRaises(ValueError):self.ledger.checkpoint(snap,"1"*40,self.receipt)
        with self.assertRaises(ValueError):self.ledger.checkpoint(self.ledger.snapshot(),f"{1:040x}",self.receipt)
        self.confirm()
        self.ledger.incident(self.receipt)
        self.confirm()
        self.assertTrue(self.ledger.status()["hold"])
        with self.assertRaises(ValueError):self.perform(2)

    def test_allocation_and_pilot_boundary(self):
        self.qualify()
        for i in range(244):
            if i%24==0 and i>0:
                with self.assertRaises(ValueError):self.perform(i)
                self.confirm()
            if i==240:
                with self.assertRaises(ValueError):self.perform(i)
                self.ledger.qualify("paired_engine_and_cache",self.receipt)
            if i==242:
                self.confirm()
            self.perform(i)
        self.confirm()
        with self.assertRaises(ValueError):self.perform(244)
        self.ledger.qualify("pilot_review",self.receipt)
        self.perform(244)
        self.clock[1]+=3601
        self.confirm()
        self.assertEqual(self.ledger.status()["exported_slots"],245)
        self.assertTrue(self.ledger.status()["hold"])
        self.assertFalse(self.ledger.status()["inventory_closed"])

if __name__=="__main__":
    unittest.main(verbosity=2)
