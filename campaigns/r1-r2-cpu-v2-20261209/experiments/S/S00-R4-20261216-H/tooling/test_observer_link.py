"""Offline check of the observer readiness handshake. The remote command is run locally."""
import subprocess as sp,tempfile,threading,time,unittest
from pathlib import Path
from observer_link import api_command,plans_command,Gate,READY
class Link(unittest.TestCase):
    def run_api(self,d):
        (Path(d)/'events').mkdir()
        log=Path(d)/'events'/'api.log'
        log.write_bytes(b'before\n')
        p=sp.Popen(['sh','-c',api_command(d,prefix='')],stdout=sp.PIPE,stderr=sp.DEVNULL)
        return log,p
    def test_line_after_ready_is_delivered_and_earlier_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            log,p=self.run_api(d)
            try:
                gate=Gate(['api']);seen=[]
                def read():
                    for raw in iter(p.stdout.readline,b''):
                        if not gate.feed('api',raw):seen.append(raw)
                t=threading.Thread(target=read,daemon=True);t.start()
                gate.wait(10)
                with log.open('ab') as f:f.write(b'after\n')
                for _ in range(100):
                    if seen:break
                    time.sleep(0.05)
                self.assertEqual(seen,[b'after\n'])
            finally:
                p.terminate();p.wait(5)
    def test_ready_is_not_an_observation(self):
        g=Gate(['plans','api'])
        self.assertTrue(g.feed('plans',READY+b'\n'))
        self.assertFalse(g.feed('api',b'{"kind":"Event"}\n'))
        self.assertRaises(TimeoutError,g.wait,0.05)
        self.assertTrue(g.feed('api',READY+b'\n'))
        g.wait(0.05)
    def test_plans_command_prints_ready_first(self):
        self.assertEqual(plans_command('kubectl logs -f x --since=4s'),'echo RG-OBSERVER-READY; kubectl logs -f x --since=4s')
        out=sp.run(['sh','-c',plans_command('true')],stdout=sp.PIPE,check=True).stdout
        self.assertEqual(out,READY+b'\n')
    def test_api_command_has_no_unquoted_variable_for_the_outer_shell(self):
        c=api_command('/h')
        self.assertEqual(c.count("'"),2)
        self.assertTrue(c.startswith("sudo -n sh -c '") and c.endswith("wait $t'"))
if __name__=='__main__':unittest.main()
