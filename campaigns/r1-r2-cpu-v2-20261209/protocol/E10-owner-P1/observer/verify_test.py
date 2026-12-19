"""Synthetic journal integrity tests only."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from verify import verify


class Observation(unittest.TestCase):
    def test_journal(self):
        o = dict(PID=8, Cgroup="42", ContainerID="c", Boot="b", StartTicks=1)
        h = dict(after_nvidia=dict(pid=8, boot="b", id="c", status="created"),
                 observed=dict(pid=8, leaf=42, container_id="c", boot="b", process_start_ticks=1))
        ready = dict(pid=8, leaf=42, boot="b", start_ticks=1, exe="/test/runc", start_ns=5, simulated=False)
        start = dict(pid=8, tid=8, leaf=42, monotonic_ns=6, kind="exec", filename="/usr/bin/python3.12")
        exit_row = dict(pid=8, tid=8, leaf=42, monotonic_ns=8, kind="exit")
        for case in ("allow", "deny", "extra", "loss", "restarted", "gap", "duplicate", "other-leaf", "no-exit"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as w:
                obs = copy.deepcopy(o)
                rows = [start.copy(), exit_row.copy()]
                if case == "deny":
                    rows.pop(0)
                if case == "extra":
                    rows[0]["filename"] = "/test/other"
                if case == "other-leaf":
                    rows[0]["leaf"] = 43
                if case == "no-exit":
                    rows.pop()
                if case == "duplicate":
                    rows.insert(0, start.copy())
                if case == "restarted":
                    obs["StartTicks"] += 1
                end = dict(ready, complete=True, withdrawn=True, leader_exits=1, exec_count=int(case!="deny"),
                           end_ns=9, generated=len(rows)+int(case=="gap"), recorded=len(rows), dropped=int(case=="loss"))
                for name, value in [("attached", dict(boot="b", attached_ns=3)), ("ready", ready), ("result", end)]:
                    (Path(w)/(name+".json")).write_text(json.dumps(value))
                (Path(w)/"events.jsonl").write_text("".join(json.dumps(x)+"\n" for x in rows))
                if case not in ("allow", "deny", "extra"):
                    self.assertRaises(ValueError, verify, w, obs, h)
                    continue
                got = verify(w, obs, h)
                self.assertEqual(got["observed_successful_exec"], case != "deny")
                self.assertEqual(got["expected_dispatch"], case == "allow")


if __name__ == "__main__":
    unittest.main()
