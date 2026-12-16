import unittest
from verify import *
class ConcurrentHooks(unittest.TestCase):
    def test_two_tids_same_time(self):
        d=here/'records/S-054'
        data=[l for l in (d/'agent.log').read_text().splitlines() if ' ns=4225266149335 ' in l]
        self.assertEqual(len(data),2)
        keys={(re.search(r'tid=(\d+)',l)[1],re.search(r'port=(\d+)',l)[1]) for l in data}
        self.assertEqual(keys,{('98350','32181'),('98351','32182')})
        import tempfile
        with tempfile.TemporaryDirectory() as out:
            r=verify(d,Path(out))
            self.assertEqual((r['calls'],r['pre_receipts'],r['denied']),(1000,18,482))
