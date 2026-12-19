"""Local asset collision regression tests. No VM, policy or keys required."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import package_p5 as package


class AssetIsolation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "assets").mkdir()
        self.host = self.root / package.PROFILE
        self.host.write_bytes(b"controller")
        pins = patch.multiple(package, HOST=package.digest(b"controller"), GUEST=package.digest(b"guest"))
        pins.start()
        self.addCleanup(pins.stop)

    def test_controller_preserved(self):
        package.stage_asset(self.root, package.PROFILE, b"guest", b"guest")
        self.assertEqual(self.host.read_bytes(), b"controller")
        self.assertEqual((self.root/"assets"/package.PROFILE).read_bytes(), b"guest")
        with self.assertRaises(ValueError):
            package.stage_asset(self.root, package.PROFILE, b"guest", b"guest")

    def test_wrong_profile(self):
        for initial, rendered in ((b"guest", b"rewritten"), (b"foreign", b"foreign")):
            with self.assertRaises(ValueError):
                package.stage_asset(self.root, package.PROFILE, initial, rendered)
        self.host.write_bytes(b"guest")
        with self.assertRaises(ValueError):
            package.stage_asset(self.root, package.PROFILE, b"guest", b"guest")

    def test_unknown_collision(self):
        (self.root/"other").write_bytes(b"local")
        for raw in (b"local", b"unexpected"):
            with self.assertRaises(ValueError):
                package.stage_asset(self.root, "other", raw, b"foreign")
        self.assertEqual((self.root/"other").read_bytes(), b"local")

    def test_permitted_transform(self):
        (self.root/"session.sh").write_bytes(b"same")
        package.stage_asset(self.root, "session.sh", b"same", b"fresh")
        self.assertEqual((self.root/"session.sh").read_bytes(), b"fresh")
        self.assertEqual((self.root/"assets/session.sh").read_bytes(), b"fresh")

    def test_path_escape(self):
        for bad in ("..", "../outside", "a/b", "/absolute"):
            with self.assertRaises(ValueError):
                package.stage_asset(self.root, bad, b"", b"")


if __name__ == "__main__":
    unittest.main()
