import unittest

import run


def unit(targets, paths=None):
    return dict(targets=targets,exec_forms=[],file_forms=paths or [])


class Checks(unittest.TestCase):
    def test_mixed(self):
        rows=[unit(["network","file"],["glob"]),unit(["other"]),unit(["indeterminate"])]
        self.assertEqual(run.combination(rows[0]),"file+network")
        count=run.counts("test",rows)
        self.assertEqual((count["any_target"],count["mixed"],count["file"],count["network"]),(1,1,1,1))
        self.assertEqual(count["units"],3)

    def test_many_forms(self):
        counts=run.path_counts("test",[unit(["file"],["prefix","exact","glob"])],"file")
        self.assertEqual((counts["denominator"],counts["multiple_forms"],counts["exact"]),(1,1,1))

    def test_invalid_path(self):
        for forms in (["glob","glob"],["unspecified","exact"],[],["missing"]):
            with self.assertRaises(ValueError):
                run.path_counts("test",[unit(["file"],forms)],"file")

    def test_reject_bad_targets(self):
        for targets in ([],["file","other"],["exec","exec"],["file","unknown"]):
            with self.assertRaises(ValueError):
                run.combination(unit(targets))

    def test_unreviewed_content(self):
        for coder in run.CODERS:
            with self.assertRaises(ValueError):
                coder.classify(b"unreviewed data",None)


if __name__=="__main__":
    unittest.main()
