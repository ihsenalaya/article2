import tempfile,sys,json,unittest,hashlib
from pathlib import Path
import external_ports as x
lab=Path(__file__).resolve().parents[1]
v=lab.parent/'E10-live-20261218-D1/app/variants'
sys.path.insert(0,str(v/'integration'))
import test_ports as fx
from cryptography.exceptions import InvalidSignature
class Test(unittest.TestCase):
 def setUp(self):
  tmp=tempfile.TemporaryDirectory()
  self.addCleanup(tmp.cleanup)
  self.root=Path(tmp.name).resolve()
  self.f=fx.Ports()
  self.f.setUp()
  self.c=self.f.cycle('violation')
  self.p=dict(source='external-cpu',address=fx.TARGET['ipv4'],port=fx.TARGET['port'],boot_sha256=x.digest(b'other'),
   placement_sha256='1'*64,public_hex=self.f.witness.public_key().public_bytes_raw().hex(),spool=str(self.root))
  self.cfg=self.root/'witness-profile.json'
  self.log={}
 def setup(self):
  self.cfg.write_bytes(fx.p.wire(self.p))
  return x.connect(self.c,fx.p,lambda n,v:self.log.update({n:v}),self.cfg,x.digest(self.cfg.read_bytes()))
 def frame(self,p,stage,g,change=False):
  f=self.root/(p.binding['context_sha256']+'.'+stage+'.json')
  frame=self.f.signed(stage,p.binding,g)
  if change:frame['body']['record']['listener']='tampered'
  f.write_bytes(fx.p.wire(frame))
 def test_readonly(self):
  p=self.setup();self.frame(p,'before',None)
  self.assertTrue(p.witness_positive(fx.TARGET)['received'])
  self.c.channel.stimulated=self.c.channel.closed=True
  self.c.channel.position=4
  guest=dict(pid=1,tid=1,begin_ns=2,connect_end_ns=6,target=fx.TARGET,connect_errno=1,connect_timeout=False,sent=False)
  self.frame(p,'after',guest)
  self.assertFalse(p.witness_finish(fx.TARGET,guest)['received'])
  self.assertEqual(len(self.log),2)
 def test_tamper(self):
  p=self.setup();self.frame(p,'before',None,True)
  self.assertRaises(InvalidSignature,p.witness_positive,fx.TARGET)
  self.assertIn('witness-signed-before',self.log)
 def test_missing(self):
  self.assertRaises((ValueError,FileNotFoundError),self.setup().witness_positive,fx.TARGET)
 def test_same_boot(self):
  self.p['boot_sha256']=x.digest(b'boot')
  self.assertRaises(ValueError,self.setup)
 def test_wrong_role(self):
  self.c=self.f.cycle('revoke')
  self.assertRaises(ValueError,self.setup)
 def test_wrong_endpoint(self):
  self.p['port']+=1
  self.assertRaises(ValueError,self.setup)
 def test_wrong_key(self):
  self.p['public_hex']=self.f.sender.public_key().public_bytes_raw().hex()
  self.assertRaises(ValueError,self.setup)
 def test_build(self):
  text='negative_ports=ports.Ports\ndef run(cycle):return negative_ports(cycle)\n'
  result=x.adapt(text,'1'*64)
  self.assertIn('external_ports.connect',result)
  self.assertRaises(ValueError,x.adapt,result,'1'*64)
if __name__=='__main__':unittest.main()
