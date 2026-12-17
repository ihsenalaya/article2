import unittest
import roster as r
import test_fixture_topup as f
class Roster(unittest.TestCase):
    def setUp(self):f.install()
    def test_slots_continue_the_original_numbering(self):
        rows=r.roster()
        self.assertEqual([x['slot'] for x in rows],['S8-%03d'%i for i in range(361,361+len(rows))])
    def test_each_delay_unit_has_the_three_delays_once(self):
        by=r.by_unit()
        for u in r.units():
            if u['kind']=='delay':self.assertEqual(sorted(x['delay_ms'] for x in by[u['unit']]),[50,250,1000])
    def test_a_delay_unit_may_list_one_delay(self):
        r.topup=lambda:[dict(unit='T-01',kind='delay',delays=[250]),dict(unit='T-02',kind='series',concurrency=10)]
        rows=r.roster()
        self.assertEqual([(x['unit'],x['stratum']) for x in rows[:2]],[('T-01','delay_250'),('T-02','conc_10')])
        self.assertEqual(len(rows),1+10)
    def test_fixed_design(self):
        for x in r.roster():
            self.assertEqual((x['version'],x['condition'],x['launcher'],x['mode'],x['probe_period_ms']),('revision','S1',0,'enforce',20))
    def test_order_is_deterministic(self):
        self.assertEqual(r.render(),r.render())
if __name__=='__main__':unittest.main()
