"""Offline test vectors. No API contact or device access."""
import importlib.util
import unittest
from pathlib import Path
src=Path(__file__).with_name('profile.py')
spec=importlib.util.spec_from_file_location('h0profile',src)
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
PY='/usr/bin/python3.12'
class Profile(unittest.TestCase):
 def test_deny(self):
  r=p.signed(PY,p.GPU[:3])
  for rule in r.values():self.assertEqual(rule['default_action'],'deny')
  self.assertEqual(r['exec_policy_request']['allowed_exec_paths'],sorted({PY,*p.OBSERVED_TOOLS}))
  self.assertEqual(r['network_policy_request']['allowed_cidrs'],['127.0.0.1/32'])
 def test_devices(self):
  for g in [(),p.GPU[:2],p.GPU+('/dev/nvidia1',),p.GPU+(p.GPU[0],)]:
   with self.assertRaises(ValueError):p.signed(PY,g)
 def test_dirs(self):
  signed=p.signed(PY,p.GPU)['file_policy_request']['allowed_file_paths']
  roots=[i[len(p.TAG):] for i in signed if i.startswith(p.TAG)]
  self.assertCountEqual(roots,p.ROOTS)
  self.assertTrue(all(1<len(k)<64 for k in roots))
  self.assertFalse(any(k.startswith('/dev/nvidia') for k in signed))
  def covered(name,regular=True):
   return name in signed or (regular and any(name.startswith(r+'/') for r in roots))
  for path in ['/tmp/file','/dev/shm/pytorch-1','/models/Qwen2.5-7B-Instruct/config.json']:self.assertTrue(covered(path))
  for path in ['/dev/nvidia0','/dev/nvidiactl','/tmp2/file','/dev/shm2/1','/models/other/config.json']:self.assertFalse(covered(path))
  self.assertFalse(covered('/tmp/device',False))
 def test_exec(self):
  for cmd in ['/bin/sh','/usr/bin/python3/../sh',PY+'\n']:
   with self.assertRaises(ValueError):p.signed(cmd,p.GPU)
  with self.assertRaises(ValueError):p.signed(PY,p.GPU,['/bin/sh'])
if __name__=='__main__':unittest.main()
