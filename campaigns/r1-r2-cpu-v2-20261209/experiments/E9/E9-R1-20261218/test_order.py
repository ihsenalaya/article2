import json, tempfile, unittest
from pathlib import Path
import replay

class AttemptOrder(unittest.TestCase):
    def test_interruption_followed_by_same_session_retry(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for tag,stamp in (('a',20),('b',10)):
                folder=root/'sessions'/'session'/('slot-P50-01-'+tag)
                folder.mkdir(parents=True)
                (folder/'result.json').write_text('{}')
                (folder/'release.json').write_text(json.dumps(dict(verified_absent=True,utc=stamp)))
            self.assertEqual([x.parent.name for x in replay.ordered_attempts(root)],
                             ['slot-P50-01-b','slot-P50-01-a'])
            (folder/'release.json').write_text(json.dumps(dict(verified_absent=True,utc=20)))
            with self.assertRaises(ValueError):replay.ordered_attempts(root)
