"""Offline checks for E9 deployment, ownership tests and restoration."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

import host
import kubelet_limit
import runtime


def offline_module():
    folder = Path(__file__).resolve().parent
    t = types.ModuleType("transport")
    t.ssh = t.kub = t.send = None
    t.LAB = t.BUILD = t.HERE = folder
    with patch.dict(sys.modules, transport=t):
        spec = importlib.util.spec_from_file_location("offline_setup", folder / "setup_e9.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


e9 = offline_module()


class DeploymentTest(unittest.TestCase):
    def template(self, target):
        manager = target == "manager"
        entries = [dict(name="AGENT_IMAGE_DIGEST", value=e9.BASE["agent"])]
        if not manager:
            entries.append(dict(name="AGENT_SIGNING_KEY_HEX", value="fixture"))
        return dict(nodeSelector={"kubernetes.io/hostname": target},
                    containers=[dict(env=entries, image=e9.BASE["manager" if manager else "agent"],
                                     volumeMounts=[])], volumes=[])

    def test_round_trip(self):
        for h in (e9.A, e9.B, "manager"):
            before = self.template(h)
            live = copy.deepcopy(before)
            def kub(cmd, body=None, timeout=None):
                nonlocal live
                if " get " in cmd:
                    return e9.encode(dict(metadata=dict(uid="id"), spec=dict(template=dict(spec=live))))
                if " patch " in cmd:
                    uid, previous, update = json.loads(body)
                    self.assertEqual(uid, dict(op="test", path="/metadata/uid", value="id"))
                    self.assertEqual(previous, dict(op="test", path="/spec/template/spec", value=live))
                    live = update["value"]
                else:
                    self.assertIn("rollout status", cmd)

            snapshot = dict(uid="id", template=before)
            with patch.object(e9, "kub", side_effect=kub):
                e9.switch(h, snapshot)
                self.assertNotEqual(before, live)
                if h != "manager":
                    c = live["containers"][0]
                    self.assertEqual(c["image"], e9.AGENT)
                    self.assertEqual(c["args"], e9.FLAGS)
                    self.assertNotIn("AGENT_SIGNING_KEY_HEX", str(c))
                e9.switch(h, snapshot, True)
                e9.switch(h, snapshot, True)
                self.assertEqual(live, before)

    def test_reject_foreign_mutations(self):
        with patch.object(e9, "read_template", return_value=("new", self.template(e9.A))):
            with self.assertRaises(RuntimeError):
                e9.switch(e9.A, dict(uid="old", template=self.template(e9.A)), True)
        with self.assertRaises(RuntimeError):
            e9.retarget(e9.B, self.template(e9.A))
        with self.assertRaises(RuntimeError):
            e9.scope([e9.A, "foreign"])

    def test_limit(self):
        raw = b"kind: KubeletConfiguration\nmaxPods: 110  # original\n"
        self.assertEqual(kubelet_limit.render(raw, 250), raw.replace(b"110", b"250"))
        no_setting = b"kind: KubeletConfiguration\nfoo: true\n"
        self.assertEqual(kubelet_limit.render(no_setting, 250), no_setting + b"maxPods: 250\n")
        for invalid in [raw + b"maxPods: 200\n", b"  maxPods: 200\n", b"maxPods: bad\n"]:
            with self.assertRaises(ValueError):
                kubelet_limit.render(invalid, 250)

    def test_runtime_scope(self):
        labels = {"io.kubernetes.cri.container-type": "container",
                  "io.kubernetes.cri.container-name": "probe",
                  "io.kubernetes.cri.sandbox-namespace": "run-rgs-e9-p100"}
        spec = dict(annotations=labels)
        self.assertTrue(runtime.add_hook(spec))
        self.assertEqual(spec["hooks"]["createRuntime"][0]["path"], "/opt/rg-s/startup-hook")
        with self.assertRaises(ValueError):
            runtime.add_hook(spec)
        labels["io.kubernetes.cri.sandbox-namespace"] = "run-rgs-foreign"
        with self.assertRaises(ValueError):
            runtime.add_hook(dict(annotations=labels))
        text = "[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runc]\n"
        staged = host.generate(text)
        self.assertIn("runtimes.rgstartup", staged)
        with self.assertRaises(ValueError):
            host.generate(staged)


if __name__ == "__main__":
    unittest.main()
