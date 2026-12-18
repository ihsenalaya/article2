"""No device or Azure access. Test the actual generated finalizer in a new interpreter."""
import sys,os,signal,json,unittest,hashlib,copy,tempfile,ast,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble11 as a
import lifetime11 as life
import recovery11

def child(path,mode):
    import time,atexit
    code=ast.parse((path/'verified/H100-R5-20261217/preflight.py').read_bytes())
    fns=[f for f in code.body if isinstance(f,ast.FunctionDef) and f.name in ('first_callback','wait_for_retirement')]
    env=dict(os=os,json=json,hashlib=hashlib,sys=sys,time=time,Path=lambda p:path/'ack')
    exec(compile(ast.Module(fns,type_ignores=[]),'observer','exec'),env)
    wait=env['wait_for_retirement']
    env['wait_for_retirement']=lambda r,limit:wait(r,limit=.75 if mode=='timeout' else 5)
    stage=env['first_callback']()
    @atexit.register
    def callback():
        print('application cleanup',flush=True)
        if mode=='fault':raise RuntimeError('exit callback failure')
    print(json.dumps(stage(dict(engine='simulation',labels=['A']))))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.base=Path(cls.tmp.name)
        cls.root=cls.base/'out'
        cls.pins=a.build(cls.root)
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_build(self):
        self.assertEqual(self.pins,a.build(self.base/'rebuild'))
        prev=a.a.build(self.base/'prev')
        for k in ('h0profile.py','verified/H100-R3-20261217/h0.py','binding10.py','retirement.py','fence.py'):
            self.assertEqual(self.pins[k],prev[k])
        code=(self.root/'admit6.py').read_text()
        self.assertLess(code.index('binding10.take('),code.index('result-observed;'))
        self.assertLess(code.index('lifetime11.ordered('),code.index('fence.mark('))
        self.assertIn('lifetime11.validate_stop(',code)
        self.assertIn('require(time.time()<min(',code)

    def test_independent_rejection(self):
        result=b'{"engine":"test"}'
        h=hashlib.sha256(result).hexdigest()
        lines=[b'H0 staged '+result,json.dumps(dict(pending_h0_checkpoint=h)).encode(),
               b'H0 awaiting retirement '+h.encode(),result]
        life.ordered(b'\n'.join(lines),result)
        for wrong in [lines[:3],lines[::-1],lines+lines[:1],[b'H0 staged bad']+lines[1:]]:
            with self.assertRaises(ValueError):life.ordered(b'\n'.join(wrong),result)
        raw=b'time stdout F H0 retired '+h.encode()+b'\n'
        life.validate_stop(raw,result)
        for wrong in [raw*2,b'',raw+b'time stderr F H0 held\n',raw[:-4]]:
            with self.assertRaises(ValueError):life.validate_stop(wrong,result)

    def test_recovery_class(self):
        self.assertTrue(recovery11.eligible('TimeoutExpired: rpc'))
        for e in ('wrong authorization','invalid or nonconforming T','CUDA error:','hook drift','invalid signature'):
            self.assertFalse(recovery11.eligible('TimeoutExpired: rpc\n'+e))

    @unittest.skipUnless(os.name=='posix','POSIX signals')
    def test_exit(self):
        for mode,code in [('normal',0),('timeout',75),('fault',75),('wrong',1)]:
            ack=self.root/'ack'
            if ack.exists():ack.unlink()
            with subprocess.Popen([sys.executable,'-IB',__file__,'--child',str(self.root),mode],
                                  stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
                try:
                    line=p.stdout.readline()
                    self.assertTrue(line.startswith(b'H0 staged '))
                    result=line[len(b'H0 staged '):].strip()
                    marker=hashlib.sha256(result).hexdigest()
                    ack.write_text(marker if mode!='wrong' else 'mismatch')
                    if mode=='normal':
                        while not line.endswith(result+b'\n') or line.startswith(b'H0 staged '):
                            nxt=p.stdout.readline()
                            self.assertTrue(nxt)
                            line+=nxt
                            if nxt==result+b'\n':break
                        life.ordered(line,result)
                        self.assertLess(line.index(b'application cleanup'),line.index(b'H0 awaiting'))
                        p.terminate()
                    line+=p.communicate(timeout=6)[0]
                    self.assertEqual(p.returncode,code)
                    self.assertEqual(line.count(b'H0 retired '+marker.encode()),int(mode=='normal'))
                    if mode=='fault':self.assertNotIn(b'H0 awaiting',line)
                finally:
                    if p.poll() is None:p.kill();p.wait()
if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--child':child(Path(sys.argv[2]),sys.argv[3])
    else:unittest.main(verbosity=2)
