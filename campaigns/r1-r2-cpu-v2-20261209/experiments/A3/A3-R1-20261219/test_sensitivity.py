"""Synthetic checks of population membership and superseded logs."""
import base64
import unittest
from unittest.mock import patch

import sensitivity
import supplement


class Populations(unittest.TestCase):
    def test_conflicting_log_copies_have_no_selected_record(self):
        message = dict(kind="log", status=200, bytes_b64=base64.b64encode(b'{"sample":1}'))
        rec, meta = supplement.logs([message], ['time stdout F {"sample":2}'])
        self.assertEqual(rec, {})
        self.assertEqual(meta["log_status"], "conflict")
        self.assertFalse(meta["api_cri_match"])

    def test_first_selection_and_log_populations(self):
        def pod(uid, attempt, duration):
            return dict(uid=uid, attempt=attempt, phase="primary", concurrency="50",
                        total_ns=str(duration), pre_ns=str(duration), residual_ns="0")
        old = pod("u","a",2_000_000_000)
        old.update(identity_match="False", generation_match="False",
                   readiness_match="False", api_cri_match="True", clock_valid="True")
        data = dict(archives=[dict(attempt="a", phase="primary", result="excluded", retry_of="", created="1"),
                              dict(attempt="b", phase="primary", result="accepted", retry_of="a", created="1")],
                    times=[pod("v","b",1_000_000_000)], superseded=[old])
        with patch.object(sensitivity,"read",side_effect=lambda dest, name: data[name]):
            result = {x["population"]: x for x in sensitivity.results(None) if x["concurrency"] == 50}
        self.assertEqual(result["first_per_slot"]["discordant"],1)
        self.assertEqual(result["retained"]["over_1s"],0)
        self.assertEqual(result["all_attempts"]["median_ms"],1500)
        self.assertEqual(result["all_attempts"]["long_residual_pct"],0)
        self.assertEqual(result["concordant_logs"]["median_ms"],1000)
