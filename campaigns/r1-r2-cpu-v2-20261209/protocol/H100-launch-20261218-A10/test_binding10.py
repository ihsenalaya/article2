"""Synthetic negative controls only, no vendor or hardware qualification."""
import unittest,sys,tempfile,base64,ast,ctypes
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble10 as a
import binding10 as b

class Cuda:
    def cuCtxGetDevice(self,p):
        p._obj.value=0
        return 0
    def cuDeviceGetUuid_v2(self,raw,dev):
        ctypes.memmove(raw,bytes(range(16)),16)
        return dev.value
    def cuDeviceGetPCIBusId(self,bus,size,dev):
        bus.value=b'0001:00:00.0'
        return dev.value

class Check(unittest.TestCase):
    def setUp(self):
        self.f=f=dict(b.cuda_identity(Cuda()),uid='u',leaf=5,pid=8,assignment='digest',result=b.sha(b'line'))
        self.o=dict(GPU=f['uuid'],UID='u',Cgroup='5',PID=8,Boot='b',ContainerID='c',Node='n',PCI='00000001:00:00.0')
        self.m=dict(self.o,Container='c')
        self.orig=dict(self.o,Assignment='digest',Nonce='12'*32)
        self.nonce=b.derive(self.orig,f,bytes(32))['Nonce']
        self.old=dict(uuid_sha256=b.sha(f['uuid'].encode()),attestationReport='different',attestationCertChain='c')
        self.live=dict(self.old,pci=f['pci'],process_found=True,attestationReport=base64.b64encode(b'test'+bytes.fromhex(self.nonce)).decode())

    def test_driver(self):
        self.assertEqual(self.f['uuid'],'GPU-00010203-0405-0607-0809-0a0b0c0d0e0f')
        c=Cuda()
        c.cuCtxGetDevice=lambda x:201
        with self.assertRaises(ValueError):b.cuda_identity(c)

    def test_correlation(self):
        b.validate(self.f,self.o,self.m,self.orig,b'line')
        for k in self.f:
            with self.subTest(field=k),self.assertRaises(ValueError):
                b.validate(dict(self.f,**{k:'x'}),self.o,self.m,self.orig,b'line')
        for field in ('Boot','Container','Node'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                b.validate(self.f,self.o,dict(self.m,**{field:'x'}),self.orig,b'line')
        with self.assertRaises(ValueError):b.validate(self.f,self.o,self.m,self.orig,b'other')

    def test_quote_reuse(self):
        b.check_quote(self.live,self.f,self.nonce,self.old)
        for k,v in [('pci','0002:00:00.0'),('attestationCertChain','b'),('uuid_sha256','x'),
                    ('process_found',False),('attestationReport','AA==')]:
            with self.subTest(field=k),self.assertRaises(ValueError):
                b.check_quote(dict(self.live,**{k:v}),self.f,self.nonce,self.old)
        for nonce in [b.derive(self.orig,self.f,bytes(range(32)))['Nonce'],
                      b.derive(self.orig,dict(self.f,leaf=6),bytes(32))['Nonce'],self.orig['Nonce']]:
            with self.assertRaises(ValueError):b.check_quote(self.live,self.f,nonce,self.old)

    def test_build(self):
        with tempfile.TemporaryDirectory() as t:
            out=Path(t)/'output'
            pins=a.build(out)
            prior=a.a.build(Path(t)/'prior')
            for name in ('h0profile.py','verified/H100-R3-20261217/h0.py','retirement.py','fence.py'):
                self.assertEqual(prior[name],pins[name])
            text=(out/'admit6.py').read_text()
            order=['binding10.take(', 'fence.mark(', "observe_state('checkpoint-finish')",' verify_tail(w,tip)\n binding10.finish']
            self.assertEqual([text.index(v) for v in order],sorted(text.index(v) for v in order))
            self.assertNotIn('sign(',a.verifier())
            self.assertIn('h0-assignment',a.verifier())
            self.assertEqual(pins,a.build(Path(t)/'rebuilt'))

if __name__=='__main__':unittest.main(verbosity=2)
