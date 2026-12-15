"""Reject discontinuities and missing lock witnesses with no live operations."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from verify_time import verify_intervals, verify_samples
from lock.check import check
from clocks import cross_host_interval

HERE = Path(__file__).resolve().parent


class Controls(unittest.TestCase):
    def test_cross_host_interval(self):
        bound = cross_host_interval(100, 145, (25,35), 2)
        self.assertEqual(bound, dict(lower_ns=8,upper_ns=22,order="local_first"))
        self.assertEqual(cross_host_interval(100, 120, (25,35))["order"], "remote_first")
        for bound in (None,(5,20),(20,21),(5,30)):
            self.assertEqual(cross_host_interval(100,120,bound)["order"], "indeterminate")
        with self.assertRaises(ValueError):
            cross_host_interval(100,120,(25,10))

    def test_deadlines(self):
        self.assertEqual(verify_intervals([0,1200,2400,3600]),[1200]*3)
        for times in ([0,1200,2400],[0,1200,1200,3600],[0,3000,4200,5400]):
            with self.assertRaises(ValueError):
                verify_intervals(times)

    def test_samples(self):
        data = [dict(minute=i,elapsed_ns=i*60*10**9,utc_ns=(i+1)*60*10**9) for i in range(61)]
        verify_samples(data)
        for rows in (data[:-1], data[:12]+data[11:], data[:30]+data[31:]):
            with self.assertRaises(ValueError):
                verify_samples(rows)
        for key in ("elapsed_ns","utc_ns"):
            rows = deepcopy(data)
            rows[29][key] = rows[28][key]
            with self.assertRaises(ValueError):
                verify_samples(rows)

    def test_witness(self):
        data = list(map(json.loads,(HERE/"lock/attempt-02.jsonl").read_bytes().splitlines()))
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/"altered.jsonl"
            for index, key, wrong in [(2,"eperm",False),(2,"links",data[1]["links"]),
                                      (3,"type",1),(3,"tgid",5),(4,"success",False)]:
                rows = deepcopy(data)
                rows[index][key] = wrong
                file.write_text("".join(json.dumps(r)+"\n" for r in rows))
                with self.assertRaises(ValueError):
                    check(file)


if __name__ == "__main__":
    unittest.main()
