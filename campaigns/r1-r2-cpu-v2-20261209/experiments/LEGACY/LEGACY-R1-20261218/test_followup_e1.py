"""Synthetic-only tests for the requested extra E1 deployment."""
import unittest
from followup_e1 import cohort
import plan


class FollowupTests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(slot=f'LEGACY-E1-N050-{i:02}', requested=50, attempt=f'id-{i}',
                          active=49 if i == 1 else 50, activation_mean_ms=1000*i)
                     for i in range(1, 7)]

    def test_isolated_control(self):
        initial = list(plan.plan())
        self.assertEqual(len(initial), 25)
        self.assertNotIn(plan.extra()['slot'], {r['slot'] for r in initial})
        self.assertEqual(plan.extra(), dict(initial[10], repetition=6, slot='LEGACY-E1-N050-06'))
        self.assertEqual(list(plan.validation_rows()), initial + [plan.extra()])

    def test_first_timeout_is_retained(self):
        s = cohort(self.rows)
        self.assertEqual((s['active'], s['requested'], s['mean_ms']), (299, 300, 3500))
        self.assertAlmostEqual(s['ci95_low_ms'], 1536.6856927, places=5)
        self.assertAlmostEqual(s['ci95_high_ms'], 5463.3143073, places=5)

    def test_repeated_failure_is_retained(self):
        self.rows[-1].update(active=0, activation_mean_ms=None)
        s = cohort(self.rows)
        self.assertEqual((s['active'], s['requested'], s['contributing_means']), (249, 300, 5))
        self.assertEqual(s['mean_ms'], 3000)

    def test_omitting_an_unfavorable_run_is_rejected(self):
        with self.assertRaises(ValueError):
            cohort(self.rows[1:])

    def test_duplicate_attempt_is_rejected(self):
        self.rows[-1]['attempt'] = self.rows[0]['attempt']
        with self.assertRaises(ValueError):
            cohort(self.rows)

    def test_invented_delay_is_rejected(self):
        self.rows[-1]['active'] = 0
        with self.assertRaises(ValueError):
            cohort(self.rows)
