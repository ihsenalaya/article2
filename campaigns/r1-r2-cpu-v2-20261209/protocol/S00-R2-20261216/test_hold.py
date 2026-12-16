from controller import *
import tempfile,unittest
class Retention(unittest.TestCase):
    def setUp(self):
        self.home=tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.tmp=Path(self.home.name)
    def test_s063(self):
        sys.path.insert(0,str(Q2))
        try:
            from verify import verify
            d=Q2/'records/S-063'
            before=digest_tree(d)
            observation=retain_hold(d,self.tmp/'observed',verify)
            self.assertEqual(observation['observed_pre'],9)
            self.assertEqual(observation['observed_post'],0)
            self.assertEqual(observation['raw_forbidden_witness_rows'],9)
            self.assertEqual(observation['residual_rules'],10)
            self.assertFalse(observation['eligible'])
            self.assertEqual(before,digest_tree(d))
        finally:
            sys.path.remove(str(Q2))
    def test_no_archive_not_zero(self):
        result=retain_hold(self.tmp/'empty',self.tmp/'out',None)
        self.assertIsNone(result['observed_pre'])
        self.assertIsNone(result['attempted'])
        self.assertFalse(result['eligible'])
    def test_witness_not_attribution(self):
        def incomplete(*args):raise ValueError('incomplete')
        (self.tmp/'receiver.jsonl').write_text('{"port":32181,"marker":"fixture/0000/32181"}\n')
        result=retain_hold(self.tmp,self.tmp/'out',incomplete)
        self.assertEqual(result['raw_forbidden_witness_rows'],1)
        self.assertIsNone(result['observed_pre'])
        self.assertFalse(result['eligible'])
