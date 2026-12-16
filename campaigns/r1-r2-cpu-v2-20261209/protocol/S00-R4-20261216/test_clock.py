"""Clock and admission exercises. Every time series here is simulated."""
import csv, json, os, tempfile, time, unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
import clock_source as clocks
from reservation import *
from supervisor import Limits
from linkage import R

NS=10**9
START=1_798_761_599_987_654_300  # UTC calendar boundary, with a large fractional second

def sample(origin,ns=0,delta=0,suspend=0):
    return dict(source=clocks.SOURCE,channel='a'*32,seq=10+ns//250_000_000,utc_ns=origin+ns+delta,
                tick_ns=10**12+ns,active_ns=800*NS+ns-suspend,span_ns=0,fault='')

def synthetic_lease(identities,origin=START,seconds=LIMIT,cap='6.50',end=None):
    with patch.object(clocks,'origin',return_value=sample(origin)):
        return ticket(get(R/'prices.json'),identities,approved_seconds=seconds,
            compute_cap_usd=cap,absolute_deadline_ns=end if end is not None else origin+seconds*NS)

class Clocks(unittest.TestCase):
    def setUp(self):
        self.ids={r:'uid-'+r for r in ROLES}
        self.t=synthetic_lease(self.ids)
    def test_six_hours_four_hz_rollover(self):
        start=self.t['clock_origin']
        veto=Limits(0,0,300,cutoff=start_limit_s(self.t))
        last=0
        for seq in range(86401):
            ns=seq*250_000_000
            wall,tick=clocks.elapsed_ns(start,sample(START,ns))
            self.assertEqual((wall,tick),(ns,ns))
            t=ns/NS
            if seq%800==0:last=t  # a genuine synthetic archive stage every 200 s
            self.assertEqual(veto.veto(t,t,last),'deadline' if t>=19800 else None)
        dt=lambda ns:datetime.fromtimestamp(ns/NS,timezone.utc)
        self.assertNotEqual(dt(START).date(),dt(START+ns).date())
        self.assertEqual(duration_s(self.t),21600)
        self.assertGreater((START//1_000_000)%1000,900)
    def test_clock_tolerance_and_no_rounding(self):
        start=self.t['clock_origin']
        self.assertEqual(clocks.elapsed_ns(start,start),(0,0))
        for sign in (-1,1):
            clocks.elapsed_ns(start,sample(START,1000*NS,sign*5*NS))
            with self.assertRaisesRegex(ValueError,'discontinuity'):
                clocks.elapsed_ns(start,sample(START,1000*NS,sign*(5*NS+1)))
        # A continuous 300 ppm disagreement eventually crosses the unchanged 5 s veto.
        for s in [1,3000,6000,12000,16666]:
            clocks.elapsed_ns(start,sample(START,s*NS,s*300000))
        with self.assertRaisesRegex(ValueError,'discontinuity'):
            clocks.elapsed_ns(start,sample(START,16667*NS,16667*300000))
    def test_hard_cutoffs(self):
        shorter=synthetic_lease(self.ids,end=START+12_345*NS)
        self.assertEqual(start_limit_s(shorter),10545)
        for opts in [dict(seconds=21601),dict(cap='7'),dict(cap='0.50'),dict(end=START)]:
            with self.assertRaises(ValueError):synthetic_lease(self.ids,**opts)
        with self.assertRaises(TypeError):ticket(get(R/'prices.json'),self.ids)
        with self.assertRaises(ValueError):validate(dict(self.t,epoch=self.t['epoch']+1))
    def test_suspension_reboot_and_wrong_host(self):
        origin=self.t['clock_origin']
        for values in [dict(channel='b'*32),dict(fault='suspend'),dict(source='linux'),
                       dict(seq=1),dict(span_ns=52_000_000),dict(utc_ns=0)]:
            with self.assertRaises(ValueError):clocks.elapsed_ns(origin,dict(origin,**values))
        with self.assertRaisesRegex(ValueError,'suspension'):
            clocks.elapsed_ns(origin,sample(START,124*NS,suspend=2*NS))
        with patch.object(clocks,'kernel_boot',return_value='new boot'):
            with self.assertRaisesRegex(ValueError,'reboot'):clocks.LeaseClock(self.t).elapsed()
        with patch.object(clocks,'read_sample',return_value=origin),patch.object(clocks,'stamp',
                return_value=(self.t['initial_ns']+10*NS,self.t['initial_mono_ns']+5*NS)):
            with self.assertRaisesRegex(ValueError,'suspension'):clocks.LeaseClock(self.t).elapsed()
    def test_host_disconnect_and_stale_step(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'clock.json'
            with patch.dict(os.environ,RG_S_HOST_CLOCK=str(p)):
                with self.assertRaises(FileNotFoundError):clocks.read_sample()
                meta=p.parent/'meta.json'
                meta.write_text(json.dumps(dict(source=clocks.SOURCE,channel='a'*32)))
                trace=p.parent/'samples.csv'
                def publish(ts,tail=''):
                    trace.write_text('seq,utc_ns,tick_ns,active_ns,span_ns,delta_ns,suspend_ns,gap_ns,fault\n'
                                     +f'10,{ts},5000,3500,0,0,0,0,\n'+tail)
                publish(time.time_ns()-10*NS,'11,0')
                with self.assertRaisesRegex(ValueError,'stale'):clocks.read_sample()
                publish(time.time_ns(),'11,0')
                self.assertEqual(clocks.read_sample()['seq'],10)
                publish(time.time_ns(),'11,0\n')
                with self.assertRaisesRegex(ValueError,'record'):clocks.read_sample()
                publish(time.time_ns(),'11,0,0,0,0,0,0,0,suspend\n')
                with self.assertRaisesRegex(ValueError,'host clock failure'):clocks.read_sample()
                publish(time.time_ns())
                (p.parent/'end.json').write_text('{}')
                with self.assertRaisesRegex(ValueError,'stopped'):clocks.read_sample()
        observer=clocks.LeaseClock(self.t)
        with patch.object(clocks,'read_sample',side_effect=[sample(START),sample(START,6*NS)]):
            observer.elapsed()
            with self.assertRaisesRegex(ValueError,'lost supervision'):observer.elapsed()
    def test_block_guard(self):
        with tempfile.TemporaryDirectory() as d,ExitStack() as stack:
            root=Path(d)
            (root/'epoch').write_text(str(self.t['epoch']))
            (root/'reservation.json').write_text(json.dumps(self.t))
            (root/'latest').write_text(str(START//NS))
            now=stack.enter_context(patch.object(clocks,'read_sample',return_value=sample(START,NS)))
            stack.enter_context(patch.object(time,'time_ns',return_value=START+NS))
            stack.enter_context(patch.object(time,'time',return_value=START/NS+1))
            measure=stack.enter_context(patch.object(clocks,'drift_bound',return_value=100_000_000))
            self.assertEqual(check_clock(root,block=True,remaining_slots=120),1)
            measure.return_value=313_161_000
            now.return_value=sample(START,100*NS,4_724_450_000)
            self.assertGreater(check_clock(root),100)
            with self.assertRaisesRegex(ValueError,'clock headroom'):check_clock(root,block=True,remaining_slots=76)
            now.return_value=sample(START,9000*NS)
            with self.assertRaisesRegex(ValueError,'block allowance'):check_clock(root,block=True,remaining_slots=120)
            now.return_value=sample(START,19800*NS)
            with self.assertRaisesRegex(ValueError,'start deadline'):check_clock(root)
            now.return_value=sample(START,NS)
            (root/'finished').write_text('{}')
            with self.assertRaisesRegex(ValueError,'closed'):check_clock(root)
    def test_block_trace(self):
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,RG_S_HOST_CLOCK=str(Path(d)/'clock.json')):
            p=Path(d)/'samples.csv'
            def lines(indices):
                with p.open('w') as stream:
                    writer=csv.writer(stream)
                    writer.writerow(['header'])
                    for n in indices:
                        a=sample(START,n*250_000_000,n*1_000)
                        writer.writerow([a[k] for k in ('seq','utc_ns','tick_ns','active_ns','span_ns')]+[n*1000,0,250_000_000,''])
            current=sample(START,2500000000,10000)
            lines(range(11))
            self.assertEqual(clocks.drift_bound(current),50_010_000)
            lines([0,2,10])
            with self.assertRaisesRegex(ValueError,'gap'):clocks.drift_bound(current)
            lines(range(10))
            with self.assertRaisesRegex(ValueError,'evidence'):clocks.drift_bound(current)
    def test_publication_is_not_progress(self):
        limits=Limits(0,0,300)
        self.assertEqual(limits.veto(300,300,0),'stalled')
        self.assertEqual(limits.veto(300,300,260),None)
    def test_confirmation_deadline(self):
        def utc(sec):return datetime.fromtimestamp(START/NS+sec,timezone.utc).isoformat()
        powers=[dict(vm=r,state=['PowerState/deallocated'],utc=utc(21000)) for r in ROLES]
        states=dict(states={r:['PowerState/deallocated'] for r in ROLES},utc=utc(21001))
        self.assertGreater(check_history(self.t,[dict(event='reserved',utc=utc(50))],powers,states),0)
        with self.assertRaisesRegex(ValueError,'late start'):check_history(self.t,[dict(event='reserved',utc=utc(19801))],powers,states)
        with self.assertRaisesRegex(ValueError,'late instance'):check_history(self.t,[],powers,dict(states,utc=utc(21601)))
if __name__=='__main__':unittest.main(verbosity=2)
