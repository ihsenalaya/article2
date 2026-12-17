"""The node-side agent log reader keeps lines across kubelet rotation, in time order. Offline, synthetic CRI log files."""
import gzip,os,subprocess,sys,tempfile,time,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent

def cri(epoch,frac,text,tag='F'):
    return '%s.%sZ stderr %s %s\n'%(time.strftime('%Y-%m-%dT%H:%M:%S',time.gmtime(epoch)),frac,tag,text)

class AgentLog(unittest.TestCase):
    def test_rotation_keeps_every_line(self):
        now=int(time.time())
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)/'runtime-guard-agent-system_runtime-guard-agent-a-xyz_uid'/'agent';d.mkdir(parents=True)
            old=d/'0.log.20261217-062000.gz'    # rotated and compressed, before the window
            mid=d/'0.log.20261217-062512'       # rotated, holds the first lines of the start
            cur=d/'0.log'                       # current file, holds the rest
            old.write_bytes(gzip.compress(cri(now-900,'000000001','too old').encode()))
            mid.write_text(cri(now-30,'100000000','time=x msg="startup provisional" uid=u leaf=1')+cri(now-29,'000000005','time=x msg="startup plan" uid=u leaf=1 from_ns=9'))
            cur.write_text(cri(now-29,'250000000','time=x msg="startup reply" uid=u leaf=1')+cri(now-5,'000000009','late')+'garbage line\n')
            for i,f in enumerate((old,mid,cur)):os.utime(f,(now-100+i,now-100+i))
            out=subprocess.run([sys.executable,'-B',str(HERE/'worker.py'),'agentlog','185'],env=dict(os.environ,RG_PODLOG_ROOT=t),capture_output=True,text=True,check=True).stdout.splitlines()
            self.assertEqual(out[:3],['time=x msg="startup provisional" uid=u leaf=1','time=x msg="startup plan" uid=u leaf=1 from_ns=9','time=x msg="startup reply" uid=u leaf=1'])
            self.assertIn('late',out);self.assertNotIn('too old',out);self.assertEqual(len(out),4)
    def test_window_excludes_older_lines(self):
        now=int(time.time())
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)/'runtime-guard-agent-system_runtime-guard-agent-a-xyz_uid'/'agent';d.mkdir(parents=True)
            (d/'0.log').write_text(cri(now-400,'000000001','before')+cri(now-10,'000000001','inside'))
            out=subprocess.run([sys.executable,'-B',str(HERE/'worker.py'),'agentlog','185'],env=dict(os.environ,RG_PODLOG_ROOT=t),capture_output=True,text=True,check=True).stdout.splitlines()
            self.assertEqual(out,['inside'])
if __name__=='__main__':unittest.main()
