"""Regression checks on the redacted projection only, no Kubernetes client."""
import copy
import unittest

import prepare
from observations import check_controls


class P1Continuity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan, cls.row, cls.meta = prepare.baseline()
        cls.saved = prepare.read(prepare.REPORTS/"preparation.json")

    def test_exact_parent(self):
        self.assertEqual(self.saved["baseline"], self.meta)
        self.assertEqual(self.meta["case"], 3)
        self.assertEqual(self.meta["study"], "E10-owner-P1")
        self.assertEqual(prepare.digest(self.plan["cases"]["3"]), self.meta["requirements_sha256"])

    def test_other_profile_is_not_a_control(self):
        plan = copy.deepcopy(self.plan)
        plan["cases"]["3"] = plan["cases"]["2"]
        with self.assertRaises(ValueError):
            prepare.require_enriched(plan)

    def test_archived_observations(self):
        check_controls(self.saved["archived_controls"], self.plan, self.row, self.meta)

    def test_incomplete_measurement_is_not_evidence(self):
        for section, key in (("spec","generation"), ("spec","same_spec"),
                             ("spec","owner_fields_sha256"), ("spec","decision_hash"),
                             ("lot","t_sha256"), ("lot","key_releases"),
                             ("lot","outputs_sha256"), ("lot","inference_outputs")):
            obs = copy.deepcopy(self.saved["archived_controls"])
            obs[section][key] = None
            with self.subTest(field=key), self.assertRaises(ValueError):
                check_controls(obs, self.plan, self.row, self.meta)

    def test_required_samples(self):
        obs = copy.deepcopy(self.saved["archived_controls"])
        obs["source_commitments"].pop("active")
        with self.assertRaises(ValueError):
            check_controls(obs, self.plan, self.row, self.meta)

    def test_no_new_endpoints_inferred(self):
        self.assertEqual(set(self.saved["extension_endpoints"]), set(prepare.EXTENSIONS))
        for endpoint in self.saved["extension_endpoints"].values():
            self.assertTrue(endpoint and all(x is None for x in endpoint.values()))
        self.assertEqual(self.saved["new_hardware_trials"], 0)
        self.assertEqual(self.saved["new_hardware_reservations"], 0)


if __name__ == "__main__":
    unittest.main()
