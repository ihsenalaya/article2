import copy
import csv
import unittest
from pathlib import Path
from activation import summarize
from plan import plan


class CheckActivation(unittest.TestCase):
    def setUp(self):
        self.example = dict(next(plan()), attempt='a', clock='CLOCK_MONOTONIC', pilot_boot_id='b',
                            previous_absent=True, stream_complete=True, system_pods=7, other_pods=1, freeze_ns=50_000_000,
                            rows=[dict(name='p1', uid='u1', outcome='active', attempt='a', pilot_boot_id='b',
                                       request_ns=0, assigned_ns=1, running_ns=400, ready_ns=10_000_000,
                                       assignment_timeout_ns=None, decision_ns=50, active_ns=5_000_000,
                                       policy_decision='active', policy_uid_target='u1', enforcement_ready_at='2026-01-01T00:00:00Z')])
        self.r = self.example['rows'][0]

    def test_roster(self):
        with Path(__file__).with_name('roster.csv').open(newline='') as f:
            planned = list(csv.DictReader(f))
        self.assertEqual(len({r['slot'] for r in planned}), 25)
        self.assertEqual(planned, [{k: str(v) for k, v in r.items()} for r in plan()])
        self.assertEqual(sum(r['series']=='E4' for r in planned), 5)

    def test_separate_delays(self):
        result = summarize(self.example)
        self.assertEqual(result['activation_mean_ms'], 5.0)
        self.assertEqual(result['details'][0]['ready_ms'], 10.0)
        self.assertEqual(result['available_before'], 102)

    def test_late_assignment(self):
        self.r.update(outcome='assignment_timeout', assignment_timeout_ns=100, assigned_ns=301,
                      active_ns=None, decision_ns=None)
        result = summarize(self.example)
        self.assertEqual(result['assignment_seen_after_timeout'], 1)
        self.assertEqual(result['assigned'], 1)
        self.assertEqual(result['convergence_timeout'], 0)
        self.assertIsNone(result['activation_mean_ms'])

    def test_convergence_timeout(self):
        self.r.update(outcome='convergence_timeout', active_ns=None)
        result = summarize(self.example)
        self.assertEqual(result['convergence_timeout'], 1)
        self.assertEqual(result['active'], 0)
        self.assertEqual(result['ready'], 1)

    def test_bad_lineage(self):
        for field, value in [('attempt', 'x'), ('pilot_boot_id', 'b2'), ('policy_uid_target', 'u2'),
                             ('policy_decision', 'pending'), ('enforcement_ready_at', None), ('active_ns', -2)]:
            run = copy.deepcopy(self.example)
            run['rows'][0][field] = value
            with self.assertRaises(ValueError):
                summarize(run)

    def test_missing_stage_or_wrong_occupancy(self):
        for field, value in [('system_pods', None), ('previous_absent', False), ('clock', 'UTC'),
                             ('stream_complete', False), ('max_pods', 250), ('cpu_online', 2), ('user_mask', '0-7'), ('user_cpus', 8), ('rows', [])]:
            with self.assertRaises(ValueError):
                summarize(dict(self.example, **{field: value}))
        del self.r['ready_ns']
        with self.assertRaises(KeyError):
            summarize(self.example)

    def test_identical_uid(self):
        rows = [dict(self.r, name=f'p{i}') for i in range(10)]
        with self.assertRaises(ValueError):
            summarize(dict(self.example, rows=rows, concurrency=10, slot='LEGACY-E1-N010-01', converge_timeout_s=90))


if __name__ == '__main__':
    unittest.main()
