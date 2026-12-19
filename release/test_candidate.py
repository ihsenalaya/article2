"""Check the candidate source transform and image labels without Docker."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import candidate


class CandidateProfile(unittest.TestCase):
    def setUp(self):
        self.cpu = (candidate.ROOT / "ebpf-agent/bpf/agent.bpf.c").read_text()

    def test_h100_dispatch(self):
        gpu = candidate.h100_source(self.cpu)
        self.assertIn(candidate.H100_ABI, gpu)
        self.assertNotIn(candidate.CPU_ABI, gpu)
        self.assertIn("0xffe1d62e0c9c6f79ULL", gpu)
        file_decision = gpu.split("static __always_inline __u8 file_decision(", 1)[1]
        dispatch = file_decision.index("h0_file(file, id, path, len, 2)")
        denial = file_decision.index("if (match == 0)")
        inode = file_decision.index("bpf_inode_storage_get")
        self.assertLess(dispatch, denial)
        self.assertLess(denial, inode)
        self.assertIn("return by_id->allow", file_decision)

    def test_reject_changed_or_duplicate_sites(self):
        for fragment in (candidate.CPU_ABI, candidate.PATH_LOOKUP):
            for source in (self.cpu.replace(fragment, ""), self.cpu + fragment):
                with self.subTest(fragment=fragment), self.assertRaises(ValueError):
                    candidate.h100_source(source)

    @patch.object(candidate, "build_image")
    @patch.object(candidate.subprocess, "check_output", side_effect=["", "0123456789ab" * 3 + "0123"])
    def test_candidate_images(self, git, build):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "ebpf-agent" / candidate.OBJ.parent).mkdir(parents=True)
            (work / "ebpf-agent/bpf").mkdir()
            for name in ("cpu", "h100"):
                source = work / "profiles" / name
                source.mkdir(parents=True)
                (source / candidate.OBJ.name).write_text(name)
                (source / "agent.bpf.c").write_text(name)
            candidate.images(work, True)
            self.assertEqual([call.args[2] for call in build.call_args_list], [
                "localhost/runtimeguard-operator:candidate-0123456789ab",
                "localhost/runtimeguard-ebpf-agent:candidate-0123456789ab",
                "localhost/runtimeguard-ebpf-agent:candidate-0123456789ab-h100",
            ])
