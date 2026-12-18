"""A7 build regression. No remote or GPU dependencies."""
from pathlib import Path
import tempfile
import sys
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble7

class TestPackage(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out=Path(tmp.name)/'out'
        self.files=assemble7.build(self.out)
    def test_shell_assets_and_timer(self):
        for name,old,new in [('prepare_env.sh','act7','act6'),('session.sh','rg-a7-restore','rg-a6-restore'),
                              ('session.sh','entry_state7.py','entry_state6.py'),('session.sh','handler7.py','handler6.py')]:
            f=self.out/name
            original=f.read_bytes()
            updated=original.replace(old.encode(),new.encode())
            self.assertNotEqual(updated,original)
            f.write_bytes(updated)
            with self.assertRaises(ValueError):assemble7.verify(self.out)
            f.write_bytes(original)

    def test_no_change_to_model(self):
        other=self.out.parent/'baseline'
        pin=assemble7.prepare(other)
        self.assertEqual((self.out/'stack-pin').read_text(),pin)
        for name in self.files:
            if name.startswith('verified/') or name in ('guard6.py','h0profile.py'):
                self.assertEqual((self.out/name).read_bytes(),(other/name).read_bytes())
        self.assertEqual(self.files,assemble7.build(self.out.parent/'again'))

if __name__=="__main__":unittest.main(verbosity=2)
