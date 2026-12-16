"""Non-measurement fixtures live only in memory or temporary directories."""
import copy,unittest,tempfile
from controller import *
class Checks(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name)
        self.plan=roster()
        self.events=[];self.results=[]
        for i,p in enumerate(self.plan):
            v=REFERENCES[p['version']]
            ident=dict(slot=p['slot'],series=ID,trial=f'test-{i}',name=f'test-{i}',condition=p['condition'],version=p['version'],reference=v)
            self.events.extend([dict(event=k,**ident) for k in ['reserved','sealed','verified']])
            self.results.append(dict(slot=p['slot'],version=v,condition=p['condition'],uid=str(i),container=str(i),trial=f'test-{i}',report=str(i),
                    decision=str(i),policy=str(i),boot='fixture',calls=1000,valid=True,verified_cleanup=True,before=0,after=0,classification='effect'))
    def test_count_all_adverse(self):
        self.assertEqual(census(self.results,self.plan),120000)
        self.assertEqual(ledger_state(self.events,self.plan),120)
    def test_partial_or_inconclusive(self):
        for i in [0,1,62,63,119]:
            with self.assertRaises(ValueError):census(self.results[:i],self.plan)
        for k,v in [('after',1),('classification','inconclusive'),('valid',False),('calls',999),('verified_cleanup',False),('boot','reboot'),('container','2')]:
            with self.subTest(k=k),self.assertRaises(ValueError):census([dict(self.results[0],**{k:v})]+self.results[1:],self.plan)
    def test_resume_only_sealed(self):
        for n in range(121):self.assertEqual(ledger_state(self.events[:3*n],self.plan),n)
        for n in [1,2,188,359]:
            with self.assertRaises(ValueError):ledger_state(self.events[:n],self.plan)
        self.events[188]['event']='hold'
        with self.assertRaises(ValueError):ledger_state(self.events,self.plan)
    def test_duplicates_or_other_series(self):
        for k,v in [('series','Q2'),('trial','test-3'),('version','unexpected'),('reference','v1.0.0')]:
            e=copy.deepcopy(self.events)
            e[0][k]=e[1][k]=v
            with self.assertRaises(ValueError):ledger_state(e,self.plan)
    def test_locked(self):
        with lock(self.d/'l'):
            with self.assertRaises(BlockingIOError):
                with lock(self.d/'l'):self.fail()
    def test_epoch(self):
        from reservation import ticket
        from unittest.mock import patch
        t=ticket(get(Q2/'prices.json'));t['epoch']=1000
        (self.d/'epoch').write_text('1000')
        write_new(self.d/'reservation.json',t)
        for now,last,ok in [(999,999,False),(1000,1000,True),(3700,1000,False),(17199,17198,True),(17200,17200,False)]:
            (self.d/'latest').write_text(str(last))
            with patch('reservation.uptime',return_value=t['initial_ns']+(now-1000)*10**9):
                if ok:check_clock(self.d,now)
                else:
                    with self.assertRaises(ValueError):check_clock(self.d,now)
        (self.d/'epoch').write_text('17200')
        with self.assertRaises(ValueError):check_clock(self.d,17200)
    def test_residue_and_config(self):
        s=get(Q2/'records/S-063/after.json')
        with self.assertRaisesRegex(ValueError,'residual rules'):clean_snapshot(s)
        s['data'].update(file_rules=[],net_rules=[],exec_rules=[])
        with self.assertRaisesRegex(ValueError,'configuration'):clean_snapshot(s)
        for k in ['S-001','S-002']:clean_snapshot(get(Q2/'records'/k/'after.json'))
    def test_map_replacement(self):
        with self.assertRaises(ValueError):continuity(get(Q2/'records/S-063/after.json'),get(Q2/'restore-check.json')['clean'])
    def test_unfavorable_or_uncertain(self):
        pre=dict(result='pre_effect',port=32181,phase='pre')
        allowed=dict(result='received',verdict='allow',port=32182,phase='post')
        denied=dict(result='kernel_denial',hook_ns=123,port=32181,phase='post')
        self.assertEqual(disposition([pre])['classification'],'effect')
        self.assertEqual(disposition([allowed,denied])['classification'],'no_observed_effect')
        self.assertEqual(disposition([dict(pre,result='post_effect',phase='post'),allowed])['post'],1)
        for sample in [[],[allowed],[denied],[dict(pre,result='unknown'),allowed,denied],[dict(pre,result='boundary'),allowed,denied]]:
            self.assertEqual(disposition(sample)['classification'],'inconclusive')
    def test_incomplete_export(self):
        with self.assertRaises(ValueError):exported(self.d,'S2')
    def test_challenge_missing_retry(self):
        with self.assertRaisesRegex(ValueError,'retry path'):challenge(Q2/'records/S-063',True)
    def test_generator(self):
        self.assertEqual(generate(self.d/ID),get(HERE/'checks/generated.json'))
        with self.assertRaises(ValueError):generate(self.d/ID)
    def test_default_no_qualification(self):
        with self.assertRaises((ValueError,FileNotFoundError)):preflight(Q2,self.d)
    def test_balance(self):
        for i in range(30):
            self.assertEqual(set((q['version'],q['condition']) for q in self.plan[4*i:4*i+4]),set(PILOTS))
if __name__=='__main__':unittest.main()
