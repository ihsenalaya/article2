"""The qualification check of the controller accepts the calibration of this series (one slot) and refuses a stale one. No cloud. Run: python3 -B test_controller.py"""
import json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import controller,roster
from policy_s import ID

class Preflight(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        t=Path(self.tmp.name);self.root=t/'root';self.private=t/'private'
        (self.root/'calibration').mkdir(parents=True);self.private.mkdir()
        (self.root/'calibration'/'x').write_text('calibration')
        (self.root/'reservation.json').write_text(json.dumps(dict(reservation_id='abc')))
        (self.private/'watchdog-lease').write_text('abc\n');(self.private/'epoch').write_text('1797539000')
        (self.root/'enrolled.json').write_text(json.dumps(dict(worker=dict(kernel='6.8.0-1064-azure'))))
        (self.root/'freeze.sha256').write_text(controller.sha(self.root/'reservation.json')+'  reservation.json\n')
        (self.private/'remote-freeze').write_text(controller.sha(self.root/'freeze.sha256'))
    def qualify(self,pilots):
        (self.root/'qualified.json').write_text(json.dumps(dict(id=ID,epoch=1797539000,pilots=pilots,calibration=controller.digest_tree(self.root/'calibration'))))
    def test_current_calibration_is_accepted(self):
        self.qualify(len(roster.pilots()))
        with patch.object(controller,'gate',return_value=None):controller.preflight(self.root,self.private)
    def test_stale_calibration_is_refused(self):
        self.qualify(len(roster.pilots())+1)
        with patch.object(controller,'gate',return_value=None),self.assertRaisesRegex(ValueError,'stale qualification'):controller.preflight(self.root,self.private)
if __name__=='__main__':unittest.main()
