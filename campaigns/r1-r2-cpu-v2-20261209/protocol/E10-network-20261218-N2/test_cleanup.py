"""Synthetic N2 replay. No owner, credential, network, GPU or privileged process."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))


def offline(name,args):
    if name.startswith("socket.") or name in {"subprocess.Popen","os.system"}:
        raise RuntimeError("offline test only")
sys.addaudithook(offline)

import cleanup as q


def raw(x):
    return json.dumps(x,separators=(",",":"),sort_keys=True).encode()


def empty():
    return {key:[] for key in q.MAPS}


def pending():
    return dict(empty(),cgroup_configs=[dict(key=[i],value=[1]) for i in range(2)])


class Cleanup(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=HERE)
        self.addCleanup(tmp.cleanup)
        self.w=Path(tmp.name).resolve()/"vllm-local"
        self.w.mkdir()
        self.pin=dict(maps={k:i+1 for i,k in enumerate(q.MAPS)},boot="1a1b1c1d-1234-abcd-1234-111122223333",
                      pod="11112222-1234-abcd-1234-111122223333",container="containerd://"+"a"*64)
        (self.w/"map-pins").write_bytes(raw(self.pin))
        (self.w.parent/"archive-opened-identity").write_bytes(raw(self.pin))
        self.rows=[pending(),empty(),empty()]
        for i,v in enumerate(self.rows):
            self.path(i).write_bytes(raw(v))

    def path(self,i):
        return self.w/("removed-%02d.json"%i)

    def test_intermediate_two_configs_preserved(self):
        original=[self.path(i).read_bytes() for i in range(3)]
        self.assertEqual(q.read(self.w,self.pin),self.rows)
        self.assertEqual([self.path(i).read_bytes() for i in range(3)],original)

    def test_unconditional_immediate_clean_and_limit(self):
        for count in range(2,9):
            seq=[pending()]*(count-2)+[empty(),empty()]
            self.assertEqual(q.validate(seq),seq)
        for seq in ([],[empty()],[pending()]*7+[empty(),empty()]):
            self.assertRaises(ValueError,q.validate,seq)

    def test_no_residual_rule_in_any_sample(self):
        for label in q.RULES:
            for i in range(3):
                seq=copy.deepcopy(self.rows)
                seq[i][label]=[dict(key=[42],value=[1])]
                self.assertRaises(ValueError,q.validate,seq)

    def test_incomplete_or_dirty_end(self):
        for seq in ([pending(),empty()],[empty(),pending(),empty()],[empty(),pending()]):
            self.assertRaises(ValueError,q.validate,seq)

    def test_repeated_after_success(self):
        for last in (pending(),empty()):
            self.path(3).write_bytes(raw(last))
            self.assertRaises(ValueError,q.read,self.w)

    def test_gap(self):
        self.path(2).rename(self.path(3))
        self.assertRaises(ValueError,q.read,self.w)

    def test_invalid_filename(self):
        (self.w/"removed-2.json").write_bytes(raw(empty()))
        self.assertRaises(ValueError,q.read,self.w)

    def test_missing_field_or_read_error(self):
        for k in q.MAPS:
            v=pending()
            del v[k]
            self.assertRaises(ValueError,q.validate,[v,empty(),empty()])
        for bad in (None,{},[{"error":"unavailable"}],[1]):
            self.assertRaises(ValueError,q.validate,[dict(empty(),cgroup_configs=bad),empty(),empty()])

    def test_duplicate_field(self):
        self.path(0).write_bytes(b'{"exec_rules":[],'+raw(pending())[1:])
        self.assertRaises(ValueError,q.read,self.w)

    def test_changed_agent_boot_or_map(self):
        for field,value in (("boot",self.pin["pod"]),("pod","dddddddd-1234-abcd-1234-111122223333"),
                            ("container","containerd://"+"b"*64),("maps",dict(self.pin["maps"],exec_rules=200))):
            (self.w/"map-pins").write_bytes(raw(dict(self.pin,**{field:value})))
            self.assertRaises(ValueError,q.read,self.w)
        (self.w/"map-pins").write_bytes(raw(self.pin))
        self.assertRaises(ValueError,q.read,self.w,dict(self.pin,container="containerd://"+"c"*64))

    def test_duplicate_map_or_wrong_type(self):
        for value in (True,0,self.pin["maps"]["net_rules"]):
            self.assertRaises(ValueError,q.identity,dict(self.pin,maps=dict(self.pin["maps"],exec_rules=value)))

    def test_manifest_binds_all_samples(self):
        hashes={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in self.w.iterdir()}
        self.assertEqual(hashes["map-pins"],hashlib.sha256(raw(self.pin)).hexdigest())
        self.assertEqual(q.read(self.w,hashes=hashes),self.rows)
        for i,v in enumerate(self.rows):
            self.assertEqual(hashes[self.path(i).name],hashlib.sha256(raw(v)).hexdigest())
        self.path(0).write_bytes(raw(pending())+b"\n")
        self.assertRaises(ValueError,q.read,self.w,hashes=hashes)
        self.path(0).write_bytes(raw(pending()))
        (self.w/"map-pins").write_bytes(raw(self.pin)+b"\n")
        self.assertRaises(ValueError,q.read,self.w,hashes=hashes)


if __name__=="__main__":
    unittest.main()
