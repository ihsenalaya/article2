from allowance import *
from tempfile import TemporaryDirectory
import unittest
class Test(unittest.TestCase):
    def setUp(self):
        d=TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.p=Path(d.name)/'test'
        self.r=json.loads(Path(__file__).with_name('prices.json').read_text())
        self.t=20000000
        self.i=0
    def open(self,exp='S',who=CORE,d=21600,margin=1800,unit=17000,key=None):
        self.i+=1
        self.key=key or 'simulation-%04d'%self.i
        return reserve(self.p,self.key,exp,who,self.r,self.t,d,margin,unit,now=self.t+.25)
    def close(self,who=CORE,d=21600,margin=1800):
        self.t+=d
        return release(self.p,self.key,{k:'PowerState/deallocated' for k in who},self.t-margin,self.t,d)
    def test_release(self):
        a=self.open()
        self.assertEqual(a['pending']['start_cutoff'],self.t+19800)
        self.assertEqual(self.close()['usd'],'6.354')
        self.assertRaises(ValueError,self.open,key=self.key)
    def test_busy(self):
        self.open()
        orig=self.key
        self.assertRaises(ValueError,self.open)
        self.assertRaises(ValueError,release,self.p,orig,{k:'PowerState/stopped' for k in CORE},self.t,self.t,0)
        self.assertRaises(ValueError,self.open)
    def test_b(self):
        self.assertRaises(ValueError,self.open,who=ALLOWED)
        self.open('D1',ALLOWED)
        self.close(ALLOWED)
        self.assertRaises(ValueError,self.open,'E4',ALLOWED)
    def test_total(self):
        for i in range(10):
            self.open(margin=3600)
            self.close(margin=3600)
        self.assertRaises(ValueError,self.open)
    def test_active(self):
        for i in range(9):self.open();self.close()
        self.assertRaises(ValueError,self.open)
    def test_limits(self):
        self.assertRaises(ValueError,self.open,'H0')
        self.assertRaises(ValueError,self.open,unit=19801)
        self.assertRaises(ValueError,self.open,margin=1)
        self.r['Standard_D4s_v7']['price']['unitPrice']=10
        self.assertRaises(ValueError,self.open)
    def test_chain(self):
        self.open();self.close()
        self.p.write_text(self.p.read_text().replace('simulation','changed'))
        self.assertRaises(ValueError,self.open)
    def test_lock(self):
        with locked(self.p):self.assertRaises(BlockingIOError,self.open)
    def test_rate(self):
        self.assertEqual(rate(self.r,CORE),Decimal('1.059'))
        self.assertEqual(rate(self.r,ALLOWED),Decimal('1.588'))
