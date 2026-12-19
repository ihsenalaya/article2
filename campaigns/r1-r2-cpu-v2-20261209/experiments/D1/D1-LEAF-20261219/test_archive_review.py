"""Offline accounting tests, using the same immutable public inputs as the reader."""
import json
import os
from pathlib import Path
import unittest

import archive_review as review


class ArchiveChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=os.getenv("D1_INPUT_CHECKOUT")
        cls.inputs=review.read_inputs(Path(root) if root else None)

    def test_inventory(self):
        generated=review.analyze(self.inputs)
        expected={f.name:f.read_bytes() for f in (review.HERE/"archive").iterdir() if f.is_file()}
        self.assertEqual(expected,generated)
        self.assertEqual(json.loads(generated["summary.json"])["revised_D1_credited_from_archives"],0)

    def test_history(self):
        self.assertEqual(len(review.historic(self.inputs)),10)

    def test_middle_pod_is_shared(self):
        states,pairs=review.pilot(self.inputs)
        self.assertEqual((len(states),len(pairs)),(6,4))
        for tool in review.TOOLS:
            x,y=[p for p in pairs if p["tool"]==tool]
            self.assertEqual(x["second_uid"],y["first_uid"])
            self.assertEqual((x["first_worker"],x["second_worker"],y["second_worker"]),
                             (review.A,review.A,review.B))

    def test_loss_of_local_identity(self):
        data=self.inputs.copy()
        p=review.PILOT+"tetragon/qualification/other-worker-host-cgroup.json"
        row=json.loads(data[p])
        row["stdout"]=row["stdout"].splitlines()[0]+"\n0\n"
        data[p]=json.dumps(row).encode()
        with self.assertRaisesRegex(ValueError,"local identity"):
            review.pilot(data)

    def test_separate_builds(self):
        rows=review.versions(self.inputs)
        self.assertEqual([r["starts"] for r in rows],[60,60])
        self.assertFalse(any(r["same_image_as_e4"] for r in rows))

    def test_exclude_pilots(self):
        rows=review.e4_context(self.inputs)
        self.assertEqual(len(rows),80)
        self.assertEqual(sum(r["linked_pair"] for r in rows),53)
        self.assertEqual(sum(r["revised_d1_credit"] for r in rows),0)

    def test_changed_summary(self):
        data=self.inputs.copy()
        data[review.E4+"results/pairs.csv"]+=b"\n"
        with self.assertRaisesRegex(ValueError,"manifest"):
            review.e4_context(data)


if __name__=="__main__":
    unittest.main()
