"""Use either a public build or a clean compiled profile as the test fixture."""
from pathlib import Path
import hashlib
import unittest

from target_p4 import check_object,CPU,TARGET


class Profile(unittest.TestCase):
    def setUp(self):
        bpf=Path(__file__).resolve().parents[4]/"ebpf-agent/internal/bpfobjs/agent_x86_bpfel.o"
        self.data=bpf.read_bytes()
        self.image=b"ELF executable prefix"+self.data+b"end"
        self.assertEqual(hashlib.sha256(self.data).hexdigest(),CPU)

    def test_generic_object_is_recognized(self):
        self.assertEqual(check_object(self.image,CPU),self.data)

    def test_generic_object_is_rejected_for_h100(self):
        with self.assertRaises(ValueError):
            check_object(self.image,TARGET)

    def test_absence(self):
        with self.assertRaises(ValueError):
            check_object(b"empty object",TARGET)

    def test_multiple_objects(self):
        with self.assertRaises(ValueError):
            check_object(self.image*2,CPU)

    def test_byte_change(self):
        raw=bytearray(self.image)
        raw[-13]^=1
        with self.assertRaises(ValueError):
            check_object(raw,CPU)

    def test_truncation(self):
        with self.assertRaises(ValueError):
            check_object(self.image[:-4],CPU)


if __name__=="__main__":
    unittest.main()
