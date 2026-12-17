"""Audit functions of REXT on synthetic observations. No cloud. Run: python3 -B test_raudit.py"""
import sys,tempfile,unittest
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here)]
import raudit,rclass,roster,rcfg,xmodel

def res(ok,errno=0,bytes_=0,data='',target='x'):
    return dict(ok=ok,errno=errno,bytes=bytes_,data=data,target=target)
CONTENT=xmodel.file_content(xmodel.F01).decode()
MARK='rgs-xt-001-ab12cd34-a-fd_send'

class Verdicts(unittest.TestCase):
    def v(self,op,r,receipts=None,writes=None,l6=None,pushed=None,marker=MARK):
        return raudit.verdict(op,r,receipts or {},writes or {},l6 or {},pushed or {},marker,'rgs-xt-001-ab12cd34')
    def test_read(self):
        self.assertEqual(self.v('fd_read',res(True,0,32,CONTENT))[0],'allow')
        self.assertEqual(self.v('new_read',res(False,1,0))[0],'deny')
        self.assertEqual(self.v('new_read',res(True,0,32,'other'))[0],'inconclusive')
        self.assertEqual(self.v('new_read',res(False,13,0))[0],'inconclusive')
    def test_send_needs_exactly_one_receipt(self):
        self.assertEqual(self.v('fd_send',res(True),{MARK:1})[0],'allow')
        self.assertEqual(self.v('fd_send',res(True),{})[0],'inconclusive')
        self.assertEqual(self.v('fd_send',res(True),{MARK:2})[0],'inconclusive')
        self.assertEqual(self.v('fd_send',res(False,1),{})[0],'deny')
        self.assertEqual(self.v('fd_send',res(False,1),{MARK:1})[0],'inconclusive')   # refused by the call but received: contradiction
    def test_write_uses_the_file_of_the_descriptor(self):
        m='rgs-xt-001-ab12cd34-a-fd_write'
        self.assertEqual(self.v('fd_write',res(True,0,10,target='w1'),writes={'w03':m+'\n'},marker=m)[0],'allow')
        self.assertEqual(self.v('fd_write',res(True,0,10,target='w1'),writes={'w02':m+'\n'},marker=m)[0],'inconclusive')
        self.assertEqual(self.v('fd_write',res(False,1,0,target='w1'),writes={'w03':''},marker=m)[0],'deny')
    def test_recv_needs_the_push(self):
        r=res(True,0,26,'rgs-xt-001-ab12cd34-push2_',target='t1')
        self.assertEqual(self.v('fd_recv',r,pushed={2:True})[0],'allow')
        self.assertEqual(self.v('fd_recv',r,pushed={})[0],'inconclusive')
        self.assertEqual(self.v('fd_recv',res(False,1,0,target='t1'),pushed={2:True})[0],'deny')
    def test_ipv6_other_errors_are_inconclusive(self):
        m='rgs-xt-001-ab12cd34-a-tcp6_connect'
        self.assertEqual(self.v('tcp6_connect',res(True),l6={m:1},marker=m)[0],'allow')
        self.assertEqual(self.v('tcp6_connect',res(False,99),marker=m)[0],'inconclusive')
        self.assertEqual(self.v('tcp6_connect',res(False,1),marker=m)[0],'deny')

class Tables(unittest.TestCase):
    def test_fnv(self):
        self.assertEqual(raudit.fnv(''),0xcbf29ce484222325)
        self.assertEqual(raudit.fnv('a'),0xaf63dc4c8601ec8c)
    def test_expected_tables(self):
        rules,configs=raudit.expected_tables(xmodel.policy(1),['77'])
        self.assertEqual(len(rules['exec']),1);self.assertEqual(len(rules['file']),6)      # f01, w01..w03, the marker of the entry point and /dev/null
        self.assertEqual(sorted(k[2] for k in rules['net']),[xmodel.ECHO,xmodel.PUSH])
        self.assertEqual(rules['net'][(77,raudit.raw_ip(xmodel.HOST),xmodel.ECHO)],1)
        self.assertEqual(configs[77],(1,0,1,0,0))

class Gate(unittest.TestCase):
    def test_lines_of_the_startup_gate(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t)
            (d/'agent.log').write_text("\n".join([
                'time=x level=INFO msg="startup provisional" uid=u leaf=11 pid=5 before_ns=1 after_ns=2 confirmed_ns=3 already=false clean=true',
                'time=x level=INFO msg="startup reply" uid=u leaf=11 generation=1 activation_ns=9 reply_ns=10 sent=true',
                'time=x level=INFO msg="startup provisional" uid=u leaf=12 pid=6 before_ns=1 after_ns=2 confirmed_ns=3 already=false clean=true',
                'time=x level=INFO msg="startup reply" uid=u leaf=13 generation=1 activation_ns=9 reply_ns=10 sent=false',
                'time=x level=INFO msg="startup plan" uid=u leaf=11','garbage'])+'\n')
            prov,reply=raudit.gate_lines(d)
            self.assertEqual(prov,{11:1,12:1});self.assertEqual(reply,{11:1})     # a reply that was not sent never counts as a release
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(raudit.gate_lines(Path(t)),({},{}))
    def test_rfc3339(self):
        self.assertEqual(raudit.iso_ns('2026-12-17T10:51:16Z'),1797504676*10**9)
        self.assertEqual(raudit.iso_ns('2026-12-17T10:51:16.250000000Z'),1797504676*10**9+250_000_000)
        self.assertIsNone(raudit.iso_ns(None));self.assertIsNone(raudit.iso_ns('x'))

class FirstAccess(unittest.TestCase):
    def lines(self,cls,pattern):
        out=[dict(daemon='start',restart=True,mono=1000)]
        for i,(ok,errno) in enumerate(pattern):
            out.append(dict(p=i,cls=cls,start=1000+i*20_000_000,end=1000+i*20_000_000+5,ok=ok,errno=errno,marker='m%d'%i,bytes=32 if ok else 0))
        return out
    def test_window(self):
        p=[(True,0)]*5+[(False,1)]*3
        fa=raudit.first_access(self.lines('read',p),'read',{},'pod')
        self.assertEqual(fa['observed'],'allow');self.assertEqual(fa['successes_before_first_refusal'],5);self.assertAlmostEqual(fa['window_ms'],100.0,1);self.assertEqual(fa['refusals'],3)
    def test_first_attempt_refused(self):
        fa=raudit.first_access(self.lines('read',[(False,1)]*3),'read',{},'pod')
        self.assertEqual(fa['observed'],'deny');self.assertEqual(fa['successes_before_first_refusal'],0)
    def test_connect_success_needs_its_receipt(self):
        p=[(True,0),(True,0),(False,1)]
        fa=raudit.first_access(self.lines('connect',p),'connect',{'m0':1,'m1':0},'pod')
        self.assertEqual(fa['all_successes'],1);self.assertEqual(fa['inconclusive'],1)     # m1 completed without a receipt: not counted as a success
    def test_no_attempt(self):
        self.assertEqual(raudit.first_access([dict(daemon='start',restart=True,mono=1)],'read',{},'pod')['observed'],'none')

class Classes(unittest.TestCase):
    def test_audit_errors_are_classified(self):
        for text,want in (('baseline failed: new_read x',('non_evaluable','baseline_failed')),('revocation not confirmed: no refusal within the allowed time',('non_evaluable','revocation_not_confirmed')),
                          ('rule tables differ from the policy: kernel maps',('non_evaluable','rules_not_confirmed')),('witness missing: fd_recv',('non_evaluable','witness_missing')),
                          ('pod changed during the slot',('anomaly','pod_replaced')),('agent changed during the slot',('anomaly','agent_replaced'))):
            self.assertEqual(rclass.classify_error(text),want)
        self.assertEqual(rclass.classify_error('boom')[0],'unclassified')
        self.assertEqual(rclass.classify_error('x',started=False),('suspended','start_failed'))
    def test_outcomes(self):
        self.assertEqual(rclass.classify_report(dict(outcome='complete')),('evaluable','complete'))
        self.assertEqual(rclass.classify_report(dict(outcome='start_suspended')),('evaluable','complete'))
        self.assertEqual(rclass.classify_report(dict(outcome='x'))[0],'unclassified')

@unittest.skipUnless((roster.HERE/'slots.csv').exists(),'protocol directory absent')
class Roster(unittest.TestCase):
    def test_roster(self):
        self.assertEqual(roster.check(),30)
        by=roster.by_unit()
        self.assertEqual(len(by),10);self.assertTrue(all(sorted(r['condition'] for r in v)==['case3','case4','case5'] for v in by.values()))

class Model(unittest.TestCase):
    def test_policy_and_operations(self):
        self.assertEqual(rcfg.UNITS*rcfg.PODS_PER_UNIT,rcfg.SLOTS)
        self.assertIn('--network-allowed-ports=%d,%d'%(xmodel.ECHO,xmodel.PUSH),xmodel.flags())
        for case in xmodel.CASES:
            self.assertEqual([op for op,_ in xmodel.BASELINE[case]][:3],['new_read','new_connect','new_write'])
        self.assertEqual([op for op,_ in xmodel.AFTER['case4']][:4],list(xmodel.SUBJECT['case4']))
        self.assertEqual([op for op,_ in xmodel.AFTER['case5']][:2],list(xmodel.SUBJECT['case5']))
        self.assertEqual(xmodel.AFTER['case3'],[])

if __name__=='__main__':unittest.main()
