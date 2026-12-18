"""Synthetic gates for controller-to-guest timing probes."""
from pathlib import Path
import tempfile
import unittest
import clock_spans as c

def probe(i,window=45000000):
    a=9000000000000+i
    return dict(utc0=a,utc1=a+window,remote_utc=a+17,remote_mono=23,
                lower_ns=17-window,upper_ns=17,resolution=1e-9,span_ns=window)

class Clock(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            (p/"before-clock.json").write_bytes(c.dump([probe(i) for i in range(4)]))
            s=c.export(p,p/"public")
            self.assertEqual(s,c.replay(p/"public"))
            self.assertEqual(s["results"][0]["minimum_utc_half_width_ns"],22500000)
            self.assertNotIn(b"remote_mono",(p/"public/samples.jsonl").read_bytes())

    def test_wide_or_unstable(self):
        for delta in [0,10000000]:
            lines=[]
            for i in range(4):
                x=probe(i,200000000)
                x["span_ns"]+=delta
                lines.append(c.dump(c.derive("before",i+1,x,"d"*64)))
            r=c.bounds(b"".join(lines))["results"][0]
            self.assertFalse(r["within_50ms_at_best_probe"])
            self.assertEqual(r["valid_sample_set"],delta==0)
            with self.assertRaises(ValueError):
                c.bounds(b"".join(lines[1:]))

    def test_resumed(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            stages = ["after-D1-Q8-valid-03", "requalification-03-1",
                      "requalification-03-2", "requalification-03-3",
                      "after-D1-Q8-valid-04", "after-D1-F-revoke-01", "after-D1-F-gpu_deny-01"]
            for i, stage in enumerate(stages):
                probes = [probe(4*i+j, 250000000) for j in range(4)]
                if not i:
                    probes[0]["span_ns"] -= 14577490
                (p/(stage+"-clock.json")).write_bytes(c.dump(probes))
            r = c.export(p, p/"public")
            self.assertEqual(c.replay(p/"public"), r)
            self.assertEqual(r["probes"], 28)
            self.assertEqual([x["stage"] for x in r["results"]], stages)
            self.assertEqual([x["valid_sample_set"] for x in r["results"]], [False]+6*[True])
            self.assertTrue(all(not x["within_50ms_at_best_probe"] for x in r["results"]))
            (p/"unassigned-clock.json").write_bytes(b"[]")
            with self.assertRaises(ValueError):
                c.export(p, p/"discarded")

if __name__=="__main__":
    unittest.main(verbosity=2)
