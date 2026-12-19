"""Only synthetic local inputs. No VM, GPU, OPA transaction or controller launch."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import r214_identity as screen
import r214_identity_stage as stage
import r214_preflight as prep
from owner import digest, sha, wire

HERE = Path(__file__).resolve().parent
DEVICE = "GPU-12345678-9abc-4def-8012-3456789abcde"
OTHER = DEVICE[:-1]+"f"
START = """def run():
  note("tunnel")
  try:prepare()
  except Exception:raise
  write('inspect',utc())
  note('closing')
"""


class Identity(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.events = []
        self.c = SimpleNamespace(d=self.root, note=lambda name, **v:self.events.append((name,v)))
        self.owner = SimpleNamespace(guard=Mock(), step=Mock())
        self.anchors = dict(gpu_uuid_sha256=sha(DEVICE.encode()), gpu=dict(UEID="local-device"))
        self.info = dict(trust_sha256=digest(self.anchors))
        self.freeze = digest(self.info)
        (self.root/"anchors.json").write_bytes(wire(self.anchors))
        (self.root/"freeze.json").write_bytes(wire(self.info))
        self.expected = screen.reference(self.root,self.info)
        self.folder = self.root/"identity"
        self.folder.mkdir()
        self.record()

    def record(self, uuid=DEVICE, ueid="local-device", count=1, code=0):
        claim = dict(measres="success", hwmodel="GH100 A01 GSP BROM", ueid=ueid)
        for name,value in (("uuid",uuid),("nvml",dict(uuid_sha256=sha(uuid.encode()))),
                           ("local",dict(result_code=code,claims=[claim]*count))):
            (self.folder/name).write_bytes(wire(value))

    def test_one_bounded_read(self):
        read = Mock(return_value=(DEVICE+"\n").encode())
        screen.before_upload(read,self.c.note,self.expected.uuid_sha256)
        read.assert_called_once_with(screen.QUERY,timeout=8,label="gpu-identity")
        self.assertNotIn(DEVICE,str(self.events))

    def test_early_mismatch_or_missing(self):
        for value in (OTHER.encode(), b"", b"bad", b"\xff", (DEVICE+"\n"+OTHER).encode(), None):
            read = Mock(return_value=value,side_effect=TimeoutError(DEVICE) if value is None else None)
            with self.subTest(value=value), self.assertRaises(ValueError) as err:
                screen.before_upload(read,self.c.note,self.expected.uuid_sha256)
            self.assertNotIn(DEVICE,str(err.exception))
            self.assertNotIn(OTHER,str(err.exception))
            self.assertEqual(read.call_count,1)
        self.assertNotIn(OTHER,str(self.events))

    def test_only_identified_steps(self):
        steps = screen.CheckedSteps(self.owner,self.c,self.expected)
        for name in ("grant","withhold","cache","switch"):
            with self.assertRaises(ValueError):
                steps.step(name)
        self.owner.step.assert_not_called()
        for name in ("opened","identify","grant","withhold","cache","switch"):
            steps.step(name)
        self.assertEqual(self.owner.step.call_count,6)
        self.assertNotIn("local-device",str(self.events))

    def test_late_drift(self):
        for changes in (dict(uuid=OTHER),dict(ueid="different"),dict(count=0),dict(count=2),
                        dict(code=1),dict(code=False),dict(ueid="")):
            self.record(**changes)
            steps = screen.CheckedSteps(self.owner,self.c,self.expected)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                steps.step("identify")
            with self.assertRaises(ValueError):
                steps.step("grant")

    def test_nvml_assignment(self):
        (self.folder/"nvml").write_bytes(wire(dict(uuid_sha256=sha(OTHER.encode()))))
        with self.assertRaisesRegex(ValueError,"assignment changed"):
            screen.after_identify(self.c,self.expected)

    def test_frozen_anchors(self):
        self.anchors["gpu"]["UEID"] = "new-device"
        (self.root/"anchors.json").write_bytes(wire(self.anchors))
        with self.assertRaisesRegex(ValueError,"wrong pinned enrollment"):
            screen.reference(self.root,self.info)

    def test_identify_stops_live_sequence(self):
        self.record(ueid="different")
        steps = screen.CheckedSteps(self.owner,self.c,self.expected)
        with patch.object(prep,"scope",return_value="test"),patch.object(prep,"scan",return_value={}), \
             self.assertRaisesRegex(ValueError,"differs from frozen"):
            prep.prepare(self.c,None,steps,margin=Mock(),clocks=Mock(),diagnostics=Mock(),check_controller=Mock())
        self.assertEqual([x.args[0] for x in self.owner.step.call_args_list],["opened","identify"])

    def test_rendered_upload(self):
        driver = (HERE/"series_p8.py").read_text()
        built = stage.render(START, driver, self.root, self.freeze)
        self.assertIn("CheckedSteps(owner, c, enrolled)",built["series"])
        for uuid in (OTHER,DEVICE):
            prepare = Mock()
            env = dict(prepare=prepare, sh=Mock(return_value=uuid.encode()), note=self.c.note,
                       write=Mock(),utc=Mock())
            exec(built["commissioning"],env)
            if uuid == OTHER:
                with self.assertRaisesRegex(ValueError,"before upload"):
                    env["run"]()
                prepare.assert_not_called()
            else:
                env["run"]()
                prepare.assert_called_once_with()
        for src, frozen in ((START,"0"*64),(START.replace("try:prepare()","try:pass"),self.freeze)):
            with self.assertRaises(ValueError):
                stage.render(src,driver,self.root,frozen)

    def test_stage_once_before_sealing(self):
        folder = self.root/"pack"/"out"/"controller"
        folder.mkdir(parents=True)
        (folder/"commissioning_private.py").write_text(START)
        (folder/"series_test.py").write_text((HERE/"series_p8.py").read_text())
        (folder/"p1_adapter.py").write_text("FROZEN = "+repr(self.freeze))
        sealed = folder.parent.parent/"frozen.json"
        sealed.touch()
        with self.assertRaisesRegex(ValueError,"sealed"):
            stage.install(folder,"series_test.py",self.root)
        sealed.unlink()
        stage.install(folder,"series_test.py",self.root)
        self.assertTrue((folder/"r214_identity.py").is_file())
        with self.assertRaises(ValueError):
            stage.install(folder,"series_test.py",self.root)


if __name__ == "__main__":
    unittest.main()
