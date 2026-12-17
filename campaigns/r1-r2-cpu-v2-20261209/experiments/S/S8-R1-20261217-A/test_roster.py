import unittest,collections
import roster as r
class Roster(unittest.TestCase):
    def test_counts_and_strata(self):
        rows=r.roster()
        self.assertEqual(len(rows),360)
        self.assertEqual(r.strata(rows),{'delay_50':20,'delay_250':20,'delay_1000':20,'conc_10':50,'conc_50':250})
        self.assertEqual(len(r.units()),30)
    def test_each_delay_unit_has_the_three_delays_once(self):
        by=r.by_unit()
        for u in r.units():
            if u['kind']=='delay':self.assertEqual(sorted(x['delay_ms'] for x in by[u['unit']]),[50,250,1000])
    def test_series_levels_are_five_each_and_alternate_in_pairs(self):
        levels=[u['concurrency'] for u in r.units() if u['kind']=='series']
        self.assertEqual(collections.Counter(levels),{10:5,50:5})
        for k in range(5):self.assertEqual(sorted(levels[2*k:2*k+2]),[10,50])
    def test_fixed_design(self):
        for x in r.roster():
            self.assertEqual((x['version'],x['condition'],x['launcher'],x['mode'],x['probe_period_ms']),('revision','S1',0,'enforce',20))
    def test_slots_unique_and_ordered(self):
        slots=[x['slot'] for x in r.roster()]
        self.assertEqual(slots,['S8-%03d'%i for i in range(1,361)])
    def test_order_is_deterministic(self):
        self.assertEqual(r.render(),r.render())
if __name__=='__main__':unittest.main()
