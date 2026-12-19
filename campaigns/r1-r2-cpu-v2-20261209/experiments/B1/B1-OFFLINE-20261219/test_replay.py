"""Guard the units, source identities and roster of the offline comparison."""
from pathlib import Path
import json
import os
import unittest
import replay as r


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths=os.getenv("B1_INPUT_CHECKOUT")
        with r.Archive(Path(paths) if paths else None) as archive:
            cls.data={k["path"]:archive.get(k["path"]) for k in
                      r.read_csv((r.HERE/"results"/"inputs.csv").read_bytes())}

    def test_full_replay(self):
        tables=r.replay(self.data.__getitem__)
        for k,v in tables.items():
            self.assertEqual(v,(r.HERE/"results"/k).read_bytes())
        summary=json.loads(tables["summary.json"])
        self.assertEqual([summary[x] for x in ("physical_attempts","retained","excluded_pilots",
                          "reference_slots","same_rate_and_repeat","without_nominal_match","new_trials")],
                         [46,45,5,40,18,22,0])
        self.assertFalse(summary["historical_26_fully_attributed"])
        self.assertEqual(summary["historical_loss_evaluable"],0)

    def test_crosswalk(self):
        slots,_,_,_=r.inventory(self.data.__getitem__)
        matches=r.coverage(list(slots.values()))
        self.assertEqual(r.Counter(x["offered_per_s"] for x in matches if x["nominal_match"]),
                         {100:3,1000:3,10000:3,50000:3,100000:3,"unpaced":3})
        self.assertEqual(len({x["accepted_attempt"] for x in matches if x["nominal_match"]}),18)
        self.assertEqual(next(x for x in matches if x["series_C_position"]=="B1-029")["accepted_attempt"],
                         "B1-029-r2")
        with self.assertRaises(ValueError):
            r.coverage([*slots.values(),slots["B1-001"]])

    def test_no_double_count(self):
        key=r.ROOT+"/report/tries.csv"
        rows=r.read_csv(self.data[key])
        row=next(i for i in rows if i["slot"]=="B1-029")
        row["class"]="evaluable"
        modified={**self.data,key:r.csv_bytes(rows)}
        with self.assertRaises(ValueError):
            r.inventory(modified.__getitem__)

    def test_uid_and_container(self):
        prefix=r.ROOT+"/records/B1-042/"
        pod=json.loads(self.data[prefix+"pod-before.json"])
        meta=json.loads(self.data[prefix+"trace-trace-meta.json"])
        trace=r.jsonl(self.data[prefix+"trace-trace.jsonl"])
        self.assertEqual(sum(r.checked_trace(trace,meta,pod).values()),1019)
        for k,v in (("uid","other"),("container","containerd://other")):
            with self.assertRaises(ValueError):
                r.checked_trace(trace,meta,dict(pod,**{k:v}))
        with self.assertRaises(ValueError):
            r.checked_trace(trace[:-1],meta,pod)

    def test_modified_trace(self):
        key=r.ROOT+"/records/B1-042/trace-trace.jsonl"
        altered={**self.data,key:self.data[key]+b"\n"}
        with self.assertRaisesRegex(ValueError,"trace-trace.jsonl"):
            r.replay(altered.__getitem__)

    def test_none_is_not_zero(self):
        table=r.read_csv(r.replay(self.data.__getitem__)["historical_runs.csv"])
        for row in table:
            self.assertEqual(row["summary_node_DropCount"],"0")
            self.assertEqual(row["node_drop_count_after"],"")
            self.assertEqual(row["drop_fraction_evaluable"],"False")


if __name__=="__main__":
    unittest.main()
