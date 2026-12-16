import unittest,tempfile
from unittest.mock import patch
from reservation import *
from controller import write_new,Q2
class Budget(unittest.TestCase):
    def setUp(self):
        self.home=tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.d=Path(self.home.name)
        self.rates=get(Q2/'prices.json')
        self.t=ticket(self.rates)
        write_new(self.d/'reservation.json',self.t)
        (self.d/'epoch').write_text(str(self.t['epoch']))
    def simulate(self,wall,boot,block=False):
        now=self.t['epoch']+wall
        (self.d/'latest').write_text(str(int(now)))
        with patch('reservation.uptime',return_value=self.t['initial_ns']+boot*10**9):
            return check_clock(self.d,now,block=block)
    def test_clock_rollback(self):
        with self.assertRaises(ValueError):self.simulate(10,16100)
    def test_slow_wall(self):
        with self.assertRaises(ValueError):self.simulate(16198,16201)
    def test_reboot(self):
        with patch('reservation.current_boot',return_value='other'),self.assertRaises(ValueError):self.simulate(30,30)
    def test_block(self):
        self.simulate(15900,15900,True)
        with self.assertRaises(ValueError):self.simulate(15901,15901,True)
    def test_rate(self):
        self.assertEqual(checked_rate(self.rates)*5,Decimal('5.295'))
        self.rates['Standard_D4s_v7']['price']['unitPrice']=.4
        with self.assertRaises(ValueError):checked_rate(self.rates)
    def test_scope(self):
        self.t['roles']=dict(self.t['roles'],extra='worker-b')
        with self.assertRaises(ValueError):validate(self.t)
    def test_past_release(self):
        self.t['epoch']=1797404546
        cost=check_history(self.t,rows_q2(),get(Q2/'power.json'),get(Q2/'status.json'))
        self.assertTrue(Decimal('1.47')<cost<Decimal('1.49'))
    def test_late_instance_view(self):
        self.t['epoch']=1797404546
        status=get(Q2/'status.json');status['utc']='2026-12-16T12:02:26Z'
        with self.assertRaisesRegex(ValueError,'late instance view'):check_history(self.t,rows_q2(),get(Q2/'power.json'),status)
def rows_q2():
    from policy_s import rows
    return rows(Q2/'ledger.jsonl')
