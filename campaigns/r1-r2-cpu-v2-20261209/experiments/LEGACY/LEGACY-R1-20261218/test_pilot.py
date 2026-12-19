"""Network-free tests of the LEGACY pilot and normalized E1 rows."""
import contextlib
import io
import json
import threading
import unittest
from unittest.mock import patch, Mock

from activation import summarize
from plan import plan
import pilot as p


def slot():
    return dict(next(plan()), attempt="trial", namespace="ns",
                names={"test": p.NODE}, image="pinned-workload")


def programmed():
    return p.Pilot(slot(), None, {}, "boot")


def pod():
    return dict(metadata=dict(name="test", uid="uid", resourceVersion="4"),
                spec=dict(nodeName=p.NODE), status=dict(phase="Running", conditions=[
                    dict(type="Ready", status="True")]))


def policy():
    return dict(metadata=dict(name="test", generation=1, resourceVersion="8"),
                spec=dict(binding=dict(podUID="uid"), enforcementMode="audit"),
                status=dict(decision="active", enforcementReadyAt="time"))


def manifest_decision():
    return dict(metadata=dict(name="test", namespace="ns",
                              annotations={"ai.sovereign.io/placement-token": '{"test":"unsigned-fixture"}'}))


class Controls(unittest.TestCase):
    def test_historical_workload(self):
        spec = p.manifest(slot(), "test")["spec"]
        self.assertNotIn("runtimeClassName", spec)
        self.assertEqual(spec["containers"][0]["command"], ["sleep", "3600"])
        self.assertEqual(spec["nodeSelector"]["kubernetes.io/hostname"], p.NODE)
        self.assertEqual(spec["restartPolicy"], "Never")

    def test_journal_guard(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(ValueError):
                p.emit("unsafe", obj=manifest_decision())
        self.assertEqual(output.getvalue(), "")

    @patch.object(p, "emit")
    @patch.object(p.time, "sleep")
    def test_late_assignment(self, sleep, log):
        trial = programmed()
        item = pod()
        item["spec"] = {}
        trial.api = Mock(return_value=(p.mono(), 200, item))
        self.assertIsNone(trial.create("test"))
        self.assertEqual(sleep.call_count, 120)
        self.assertEqual(trial.api.call_count, 121)
        assigned = p.mono()
        row = p.normalize(trial.rows["test"], [dict(resource="pod", mono_ns=assigned,
                          records={"test": p.pod_observation(pod())})])
        self.assertEqual(row["outcome"], "assignment_timeout")
        self.assertEqual(row["assigned_ns"], assigned)
        self.assertIsNone(row["decision_ns"])
        self.assertIsNone(row["active_ns"])

    @patch.object(p, "emit")
    def test_failed_creation(self, log):
        trial = programmed()
        trial.api = Mock(side_effect=p.APIError(409))
        self.assertIsNone(trial.create("test"))
        row = p.normalize(trial.rows["test"], [])
        self.assertEqual(row["outcome"], "create_failed")
        self.assertIsNone(row["uid"])

    @patch.object(p, "emit")
    def test_failed_decision(self, log):
        trial = programmed()
        trial.api = Mock(return_value=(p.mono(), 200, pod()))
        trial.create("test")
        trial.api = Mock(side_effect=p.APIError(409))
        trial.apply("test", manifest_decision())
        row = p.normalize(trial.rows["test"], [])
        self.assertEqual(row["outcome"], "decision_failed")
        self.assertIsNone(row["decision_ns"])

    @patch.object(p, "emit")
    def test_policy_scope(self, log):
        trial = programmed()
        trial.api = Mock(return_value=(p.mono(), 200, pod()))
        trial.create("test")
        trial.apply("test", manifest_decision())
        item = policy()
        item["status"].pop("enforcementReadyAt")
        observation = dict(resource="policy", mono_ns=p.mono(), records={"test": p.policy_observation(item)})
        self.assertEqual(p.normalize(trial.rows["test"], [observation])["outcome"], "convergence_timeout")
        for key, value in (("uid", "other"), ("mode", "enforce")):
            observation["records"]["test"] = p.policy_observation(policy())
            observation["records"]["test"][key] = value
            with self.assertRaises(ValueError):
                p.normalize(trial.rows["test"], [observation])

    @patch.object(p, "emit")
    def test_duplicate_watch_revision(self, log):
        trial = programmed()
        trial.verifiers = Mock()
        item = dict(metadata=dict(name="test", resourceVersion="10"),
                    status=dict(signature=dict(signature="sample")))
        trial.observe("report", "ADDED", item, 1)
        trial.observe("report", "MODIFIED", item, 2)
        self.assertEqual(len(trial.jobs), 1)
        trial.verifiers.submit.assert_called_once_with(trial.appraise, item, 1)

    @patch.object(p, "emit")
    def test_freeze_before_followup(self, log):
        trial = programmed()
        trial.slot.update(series="E4", post_wait_s=40)
        trial.submit, trial.snapshot, trial.poller = Mock(), Mock(), Mock()
        trial.poller.done.return_value = False
        trial.origin = 100
        trial.rows["test"] = dict(name="test", uid="uid", request_ns=110,
                                   decision_ns=130, outcome="convergence_timeout")
        trial.polls = [dict(resource="policy", mono_ns=150, records={"test": p.policy_observation(policy())})]
        with patch.object(p, "mono", return_value=200) as clock:
            def followup(op, **row):
                self.assertEqual(log.call_args.args[0], "freeze")
                self.assertEqual(log.call_args.kwargs["rows"][0]["active_ns"], 150)
                self.assertEqual(op, "freeze")
                self.assertEqual(row, {"freeze_ns": 200, "post_wait_s": 40, "uids": ["uid"]})
                clock.return_value += 40 * p.NS
                return True
            with patch.object(p, "rpc", side_effect=followup):
                trial.measure()
        trial.snapshot.assert_called_once()

    @patch.object(p, "emit")
    def test_signed_report_missing_from_watch(self, log):
        trial = programmed()
        trial.api = Mock(return_value=(123, 200, dict(metadata={"resourceVersion": "23"}, items=[
            dict(metadata=dict(name="test", resourceVersion="22"),
                 status=dict(signature=dict(signature="sample")))])))
        with patch.object(p, "mono", side_effect=[100, 100 + 6*p.NS]):
            with self.assertRaisesRegex(ValueError, "watch missing"):
                trial.snapshot()

    @patch.object(p, "emit")
    @patch.object(p, "rpc", return_value=[manifest_decision()])
    def test_poll_to_activation(self, rpc, emit):
        trial = programmed()
        applied = threading.Event()

        def respond(method, path, body=None):
            if path == trial.paths["pod"] and method == "POST":
                data = pod()
            elif path.endswith("/pods/test"):
                data = pod()
            elif path in trial.paths.values():
                items = [pod()] if path.endswith("/pods") else []
                if path == trial.paths["policy"] and applied.is_set():
                    items = [policy()]
                data = dict(items=items, metadata={"resourceVersion": "5"})
            elif method == "PATCH":
                applied.set()
                data = {}
            else:
                data = {}
            return p.mono(), 200, data

        def stream(kind, path, opened):
            opened.set()
            trial.done.wait(4)
        trial.api, trial.watch = respond, stream
        trial.run()
        rpc.assert_called_once_with("sign", items=[["test", "uid", 1]])
        records = [dict(kind=call.args[0], **call.kwargs) for call in emit.call_args_list]
        self.assertEqual(records[-1]["kind"], "closed")
        result, = [r for r in records if r["kind"] == "freeze"]
        data = {**slot(), **result, "stream_complete": True, "system_pods": 3, "other_pods": 0,
                "previous_absent": True}
        summary = summarize(data)
        self.assertEqual((summary["active"], summary["ready"], summary["assigned"]), (1, 1, 1))
        self.assertNotIn("unsigned-fixture", json.dumps(records))
        poll = next(r for r in records if r["kind"] == "poll" and r["resource"] == "policy")
        self.assertEqual(data["rows"][0]["active_ns"], poll["mono_ns"])


if __name__ == "__main__":
    unittest.main()
