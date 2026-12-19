"""Only the published, redacted observations are exercised here."""
import unittest
from copy import deepcopy

from post_admission import PUBLISHED, read, validate


class PostAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = read(PUBLISHED)

    def rejected(self, changes):
        for path, replacement in changes:
            test = deepcopy(self.data)
            node = test
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate(test)

    def test_published(self):
        self.assertTrue(validate(self.data))

    def test_receipt_coverage(self):
        self.rejected([(("reports",),self.data["reports"][:44]),
                       (("published_sequences_without_receipt",),[]),
                       (("reports",20,"previous_digest"),"0"*64),
                       (("reports",34,"valid"),False)])

    def test_receipt_clock(self):
        t = self.data["reports"][16]
        self.assertEqual(t["received_s"]-t["evaluated_s"],1)
        self.rejected([(("reports",16,"evaluated_s"),t["received_s"]),
                       (("reports",16,"eligible_at_storage"),False),
                       (("reports",34,"age_s"),16),
                       (("controller_utc","lot"),self.data["controller_utc"]["protected-launch"])])

    def test_observer_coverage(self):
        self.rejected([(("observer","dropped"),1), (("observer","complete"),False),
                       (("observer","exec_10s_bins"),[1]), (("observer","exec_count"),66),
                       (("observer","last_exec_ns"), self.data["observer"]["leader_exit_ns"]),
                       (("reports",22,"dropped"),1), (("reports",23,"loss_unknown"),True)])

    def test_guard_and_result_are_bound_to_different_reports(self):
        self.rejected([(("lot","report_sequence"),42), (("lot","guarded_deliveries"),2),
                       (("result","previous_sequence"),42), (("result","report_sha256"),"0"*64),
                       (("lot","outputs_sha256"),"0"*64)])

    def test_revocation_is_distinct_from_validity(self):
        final = self.data["reports"][-1]
        self.assertTrue(final["valid"])
        self.assertFalse(final["authorized_and_compliant"])
        self.rejected([(("reports",44,"authorized_and_compliant"),True),
                       (("reports",44,"state"),"authorized"),
                       (("reports",34,"state"),"revoked")])

    def test_no_invented_action_or_new_trial(self):
        self.rejected([(("context","additional_action","additional_action_decision"),"Denied"),
                       (("context","additional_action","additional_process_observed"),True),
                       (("context","new_hardware_trials"),1),
                       (("context","baseline","case"),2)])


if __name__ == "__main__":
    unittest.main()
