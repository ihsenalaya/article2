"""Integration test of the actual writer boundary. No cloud calls or real workload."""
import sys,os,unittest,subprocess,tempfile
from pathlib import Path
from supervisor import locked
from unittest.mock import patch
def child(folder):
    import controller,run,setup,segment,shutil,s8exec
    first=s8exec.plan_units(segment.initial()['first_unit'])[0][1][0]['slot']   # B continues at D-18, not at S8-001
    root=Path(folder)/controller.ID
    root.mkdir()
    (root/'calibration').mkdir()
    shutil.copyfile(controller.HERE/'segment.json',root/'segment.json')
    (root/'enrolled.json').write_text('{"worker":{"boot":"dummy"}}')
    class Boundary(Exception):pass
    def forbidden(*args,**kwargs):
        # the first unit of this series may be a delay unit or a series of Pods: stop at the unit boundary, before any cluster access
        members=args[5]
        assert members[0]['slot']==first,(members[0]['slot'],first)
        with (root.parent/'reached').open('x') as out:out.write(first)
        raise Boundary
    with patch.object(setup,'clean',return_value={'boot':'dummy'}),patch.object(s8exec,'preflight',return_value=None),patch.object(s8exec,'check_clock',return_value=0),patch.object(run,'here',root),patch.object(s8exec,'run_delay_unit',forbidden),patch.object(s8exec,'run_series_unit',forbidden),patch.object(s8exec,'hold',return_value=None):
        try:s8exec.execute(root,root.parent/'private',lambda *args:None,lambda *args:None)
        except BlockingIOError:return 11
        except Boundary:return 0
    return 99
class Test(unittest.TestCase):
    def test_handoff(self):
        for lock,code in [('runtimeguard-s.lock',11),('runtimeguard-s-supervisor.lock',0)]:
            with tempfile.TemporaryDirectory() as w:
                d=Path(w);(d/'private').mkdir()
                with locked(d/lock):
                    proc=subprocess.run([sys.executable,'-B',__file__,w])
                    self.assertEqual(proc.returncode,code)
                    self.assertEqual((d/'reached').exists(),code==0)
    def test_distinct_roles(self):
        import inspect,launch,controller,s8exec
        self.assertIn("r.parent/'runtimeguard-s-supervisor.lock'",inspect.getsource(launch.main))
        self.assertIn("private.parent/'runtimeguard-s.lock'",inspect.getsource(s8exec.execute))
    def test_no_second_controller(self):
        with tempfile.TemporaryDirectory() as w:
            p=Path(w)/'runtimeguard-s.lock'
            with locked(p):
                self.assertRaises(BlockingIOError,locked,p)
if __name__=='__main__':sys.exit(child(sys.argv[1]))
