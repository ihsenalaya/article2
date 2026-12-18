"""Offline test of the loader generator. No module is loaded and no time is measured."""
import ast,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare_timer as t
class Test(unittest.TestCase):
 def test_reject(self):
    for bad in (b'',b'print(1)'):
        with self.assertRaises(ValueError):t.recipe(bad)
    for bad in ('','0'*63,'0'*65,'../','z'*64):
        with self.assertRaises(ValueError):t.loader(bad)
 def test_no_build_path(self):
    text=t.loader('a'*64)
    ast.parse(text)
    for item in ('load_inline','cudaEvent','subprocess','ninja','except '):self.assertNotIn(item,text)
    for item in ('ST_RDONLY','st_uid','sha256','get_globaltimer_timestamp','RuntimeError'):self.assertIn(item,text)
 def test_no_silent_fallback(self):
    env={}
    exec(t.loader('0'*64),env)
    with self.assertRaises((FileNotFoundError,RuntimeError)):env['get_globaltimer_kernel']()
if __name__=='__main__':unittest.main()
