"""Offline transition tests. No systemd, K3s, GPU, cloud or OCI runtime is used."""
import copy
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import oci_builder
import rollout as r


def template(key, data):
    return {"metadata": {"name": key.split("/")[1], "namespace": "" if key == r.CRD else r.SYSTEM,
                         "uid": key + "-uid", "resourceVersion": "23"},
            "kind": r.KINDS[key], r.field(key): data}


def schema():
    v = dict(name="v1alpha1", storage=True, served=True, subresources={"status": {}},
             schema={"openAPIV3Schema": {"properties": {
                 "spec": {"properties": {"binding": {"type": "object"}}},
                 "status": {"properties": {"decision": {"type": "string"}}}}}})
    return template(r.CRD, dict(versions=[v]))


def data():
    cfg = dict(H0_SESSION="e10n10-" + "0" * 14, ASSIGNMENT_KEY_HEX="a" * 64)
    ca = dict(publicKeyHex="b" * 64)
    prior = {"h0-live-assignment": cfg, "attestation-scheduler-public-key": ca}
    env = dict(H0_SESSION="e10p1-" + "1" * 14, ASSIGNMENT_KEY_HEX="c" * 64)
    before = {r.CFG: template(r.CFG, cfg), r.CA: template(r.CA, ca), r.CRD: schema()}
    for key, name, image, args in ((r.MGR, "manager", r.BASE, r.MANAGER_ARGS), (r.DS, "agent", r.ORIGINAL, r.AGENT_ARGS)):
        variables = [dict(name="AGENT_IMAGE_DIGEST", value=r.ORIGINAL)]
        if key == r.DS:
            variables.append(dict(name="NODE_NAME"))
            for k in ("H0_SESSION", "ASSIGNMENT_KEY_HEX"):
                variables.append(dict(name=k, valueFrom=dict(configMapKeyRef=dict(name="h0-live-assignment", key=k))))
            variables.extend([dict(name="LSM_PATH", value="/host/sys/kernel/security/lsm"),
                              dict(name="CGROUP_ROOT", value="/host/sys/fs/cgroup")])
        c = dict(name=name, image=image, imagePullPolicy="Never", args=list(args), env=variables)
        spec = dict(replicas=1, template=dict(metadata=dict(annotations={r.STAMP: cfg["H0_SESSION"]}),
                    spec=dict(containers=[c])))
        before[key] = template(key, spec)
    new = schema()
    for part, key in (("spec", "ownerRequirements"), ("status", "attestation")):
        r.props(new["spec"])[part]["properties"][key] = dict(type="object")
    images = {name: dict(image=r.IMAGE + entry + "@sha256:" + "6" * 64,
                         archive_sha256="7" * 64, binary_sha256="8" * 64)
              for name, entry in (("manager", "manager"), ("agent", "agent-h0trees5"))}
    return before, prior, env, "d" * 64, images, new


class RolloutTests(unittest.TestCase):
    def setUp(self):
        self.items = data()
        self.before = self.items[0]
        self.states = r.profiles(*self.items)
        self.live = copy.deepcopy(self.before)
        self.record = dict(before=self.before, states=self.states, stop=int(time.time()) + 600,
                           unit="local-test", images=r.PREVIOUS)

    def simulate(self, *args, **kwargs):
        if args[0] != "patch":
            return
        key = args[1]
        obj = self.live[key]
        ops = r.json.loads(kwargs["raw"])
        self.assertEqual(ops, r.patch(key, self.before[key], obj, self.states, self.target))
        obj[r.field(key)] = ops[-1]["value"]
        obj["metadata"]["resourceVersion"] = str(int(obj["metadata"]["resourceVersion"]) + 1)

    def modify(self, target, keys):
        self.target = target
        with patch.object(r, "kub", self.simulate), patch.object(r, "get", lambda k: copy.deepcopy(self.live[k])):
            for key in keys:
                r.apply(key, self.record, target)

    def test_roundtrip(self):
        for state in ("diagnostics", "activate", "base", "base"):
            self.modify(state, r.KINDS)
            self.assertEqual({k: o[r.field(k)] for k, o in self.live.items()}, self.states[state])
        self.assertEqual(self.items, data())

    def test_interrupted_transition(self):
        for start in ("diagnostics", "activate"):
            keys = [r.CRD, r.CA, r.CFG, r.MGR, r.DS]
            for i in range(len(keys) + 1):
                with self.subTest(stage=start, partial=i):
                    if start == "activate":
                        self.modify("diagnostics", keys)
                    self.modify(start, keys[:i])
                    self.modify("base", keys)
                    self.assertEqual({k: o[r.field(k)] for k, o in self.live.items()}, self.states["base"])

    def test_no_downgrade(self):
        c = r.container(self.states["activate"][r.MGR])
        self.assertIn("--require-owner", c["args"])
        self.assertIn(dict(name="RG_E10_STRICT_RETIREMENT", value="true"), c["env"])
        self.assertEqual(c["env"][0]["value"], r.container(self.states["activate"][r.DS])["image"])
        self.assertEqual(r.container(self.states["base"][r.DS])["image"], r.ORIGINAL)
        self.assertEqual(self.states["diagnostics"][r.DS], self.states["activate"][r.DS])
        self.assertNotEqual(self.states["diagnostics"][r.DS], self.states["base"][r.DS])
        self.assertEqual(r.container(self.states["diagnostics"][r.MGR])["image"], r.STRICT)
        self.assertNotIn("--require-owner", r.container(self.states["diagnostics"][r.MGR])["args"])

    def test_drift_rejected(self):
        for key in r.KINDS:
            for field in ("uid", "name", "content"):
                with self.subTest(resource=key, field=field):
                    live = copy.deepcopy(self.live[key])
                    if field == "content":
                        live[r.field(key)]["foreign"] = True
                    else:
                        live["metadata"][field] = "foreign"
                    with self.assertRaises(RuntimeError):
                        r.patch(key, self.before[key], live, self.states, "base")

    def test_foreign_baseline(self):
        for mutation in ("session", "key", "agent", "manager", "benchmark", "pull", "schema"):
            args = data()
            before, prior, env, _, _, _ = args
            if mutation == "session":
                env["H0_SESSION"] = "old-session"
            elif mutation == "key":
                env["ASSIGNMENT_KEY_HEX"] = prior["h0-live-assignment"]["ASSIGNMENT_KEY_HEX"]
            elif mutation == "schema":
                r.props(before[r.CRD]["spec"])["status"]["properties"]["attestation"] = {}
            elif mutation == "benchmark":
                r.container(before[r.DS]["spec"])["args"][1] = "--benchmark-mode-enabled=true"
            elif mutation == "pull":
                r.container(before[r.DS]["spec"])["imagePullPolicy"] = "Always"
            else:
                r.container(before[r.DS if mutation == "agent" else r.MGR]["spec"])["image"] = "unknown"
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                r.profiles(*args)

    def test_safety_timer(self):
        with patch.object(r, "run") as call:
            r.arm(self.record)
            invocation = call.call_args_list[0].args
            self.assertIn("--on-calendar=@" + str(self.record["stop"]), invocation)
            self.assertEqual(invocation[-1], "restore")
            self.assertIn("--property=Restart=on-failure", invocation)
            self.assertIn("is-active", call.call_args.args)

    def test_rollout_failure_triggers_restore(self):
        with patch.object(r, "read", return_value=dict(self.record, boot="boot")), patch.object(r, "boot", return_value="boot"), \
                patch.object(Path, "cwd", return_value=Path(self.items[2]["H0_SESSION"])), \
                patch.object(r, "change", side_effect=[RuntimeError("test"), {}]) as change:
            with self.assertRaises(RuntimeError):
                r.execute("activate")
            self.assertEqual([x.args[1] for x in change.call_args_list], ["activate", "base"])

    def test_missing_hook_retried_only_under_same_identity(self):
        progs = [dict(id=i, type="lsm", name=name) for i, name in enumerate(r.HOOKS, 1)]
        links = [dict(id=i+4, prog_id=i) for i in range(1, 4)]
        saved = []
        with patch.object(r, "run", side_effect=[b"[]", b"[]", r.wire(progs), r.wire(links)]), patch.object(time, "sleep"):
            self.assertEqual(len(r.observe_links(1, lambda: 1, saved.append)), 3)
        self.assertEqual(len(saved), 2)
        with patch.object(r, "run", side_effect=[b"[]", b"[]"]), self.assertRaises(RuntimeError):
            r.observe_links(1, lambda: 2, saved.append)
        with self.assertRaises(RuntimeError):
            r.attachment_ids(progs, links + [links[0]])

    def test_bounded_hook_observations(self):
        saved = []
        with patch.object(r, "run", return_value=b"[]"), patch.object(time, "sleep"), self.assertRaises(RuntimeError):
            r.observe_links(1, lambda: 1, saved.append)
        self.assertEqual(len(saved), 8)

    def test_residual_rejected(self):
        with patch.object(r, "run", side_effect=[b'[{"id":1,"name":"exec_rules"}]', b'[{"key":1}]']), self.assertRaises(RuntimeError):
            r.tables()

    def test_temporary_api_error_recheck(self):
        first = True
        self.target = "activate"

        def transient(*args, **kwargs):
            nonlocal first
            if first:
                first = False
                raise subprocess.TimeoutExpired("kubectl", 3)
            return self.simulate(*args, **kwargs)

        with patch.object(r, "kub", transient), patch.object(r, "get", self.live.get), patch.object(time, "sleep"):
            r.apply(r.MGR, self.record, "activate")
        self.assertEqual(self.live[r.MGR]["spec"], self.states["activate"][r.MGR])

    def test_wrong_seed_or_binary(self):
        with self.assertRaises(ValueError):
            oci_builder.build("agent", b"substituted", b"binary")
        with self.assertRaises(ValueError):
            oci_builder.check_binary(b"not an executable", b"bogus")

    def test_oci_executable_mode(self):
        with self.assertRaises(ValueError):
            oci_builder.members(oci_builder.pack({"bad": b"a"}), "bad")

    def test_active_workload(self):
        for replies in ([b'{"items":[{}]}'], [b'{"items":[]}', b'{"items":[{}]}']):
            with patch.object(r, "kub", side_effect=replies), self.assertRaises(RuntimeError):
                r.idle()

    def test_record_write(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "record"
            r.atomic(p, r.wire(self.record))
            self.assertEqual(r.read(p)["states"], self.states)


if __name__ == "__main__":
    unittest.main()
