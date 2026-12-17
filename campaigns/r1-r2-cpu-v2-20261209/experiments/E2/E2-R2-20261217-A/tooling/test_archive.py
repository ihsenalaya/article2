import os,tempfile,unittest
from pathlib import Path
from archive_check import check

class ArchiveAdmission(unittest.TestCase):
    def test_refuse_missing_reused_insecure_or_occupied(self):
        with tempfile.TemporaryDirectory() as d:
            h=Path(d)
            (h/'vault').mkdir(mode=0o700)
            with self.assertRaises(ValueError):check(h)
            check(h,True)
            with self.assertRaises(FileExistsError):check(h,True)
            check(h)
            (h/'archive.key').chmod(0o644)
            with self.assertRaises(ValueError):check(h)
            (h/'archive.key').chmod(0o600)
            (h/'vault'/'sc08.gcm').touch()
            with self.assertRaises(ValueError):check(h)
