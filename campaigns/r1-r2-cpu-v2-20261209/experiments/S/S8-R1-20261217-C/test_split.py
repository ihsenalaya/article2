import unittest
import split
from kernel import parse
def conn(tid,tgid,t,ret=None):
    base=f'           probe-{tid:<7d} ({tgid:7d}) [001] ..... {t:.6f}: '
    return base+('sys_connect(fd: 7, uservaddr: withheld, addrlen: 10)' if ret is None else f'sys_connect -> {ret}')
def task(comm,tid,tgid,t,rest):return f'{comm:>16s}-{tid:<7d} ({tgid:7d}) [002] ..... {t:.6f}: {rest}'
UID_A='9dfbcf0e-642e-478a-a96d-a3ae66ef56e0';UID_B='11111111-2222-3333-4444-555555555555'
def pod_lines(uid,pid,tids,t0):
    u=uid.replace('-','_')
    lines=[f'         systemd-1       [005] d....  {t0:.6f}: cgroup_mkdir: root=0 id=100 level=3 path=/kubepods.slice/kubepods-besteffort-pod{u}.slice',
           task('probe',pid,pid,t0+1,f'sched_process_exec: filename=/probe pid={pid} old_pid={pid}')]
    for i,t in enumerate(tids):
        lines+= [conn(t,pid,t0+2+i*0.001),conn(t,pid,t0+2+i*0.001+0.0001,'0xffffffffffffffff')]
    lines.append(task('probe',tids[0],pid,t0+9,f'sched_process_exit: comm=probe pid={tids[0]} prio=120'))
    lines.append(f'         systemd-1       [004] d....  {t0+10:.6f}: cgroup_rmdir: root=0 id=100 level=3 path=/kubepods.slice/kubepods-besteffort-pod{u}.slice')
    return lines
class Split(unittest.TestCase):
    def setUp(self):
        a=pod_lines(UID_A,20226,[20226,20249,20250],100.0)
        b=pod_lines(UID_B,20300,[20300,20301,20302],100.0004)
        stranger=[conn(777,777,100.5),task('kubelet',888,888,100.6,'sched_process_exec: filename=/pause pid=888 old_pid=888')]
        self.trace=[l for pair in zip(a,b) for l in pair]+stranger
    def test_each_pod_gets_only_its_own_lines_in_the_sequential_format(self):
        for uid,pid,n in ((UID_A,20226,6),(UID_B,20300,6)):
            out=split.slice_trace(self.trace,uid,pid)
            self.assertEqual(sum('sys_connect' in l for l in out),n)
            self.assertFalse(any('(' in l.split(']')[0] for l in out),'thread group column removed')
            self.assertEqual(sum('sched_process_exec' in l for l in out),1)
            self.assertEqual(len(parse(out)),n//2)
            self.assertEqual(sum('cgroup_mkdir' in l for l in out),1)
    def test_unknown_process_keeps_only_cgroup_lines(self):
        out=split.slice_trace(self.trace,UID_A,None)
        self.assertTrue(out and all('cgroup_' in l for l in out))
    def test_unresolved_task_name_is_restored_only_for_the_pods_thread_group(self):
        own=conn(20249,20226,100.5).replace('probe-','<...>-',1).replace('<...>-20249 ','<...>-20249')
        other=conn(20301,20300,100.5).replace('probe-','<...>-',1)
        trace=self.trace+[own,other]
        mine=split.slice_trace(trace,UID_A,20226)
        restored=[l for l in mine if '<...>' in l]
        self.assertEqual(restored,[])
        self.assertEqual(sum(1 for l in mine if 'sys_connect(' in l and 'probe-20249' in l),2)
        self.assertEqual(split.unresolved_names(trace,20226),1)
        self.assertFalse(any('<...>' in l for l in split.slice_trace(trace,UID_B,20300)))
    def test_stale_task_name_is_replaced_for_the_pods_thread_group(self):
        stale=conn(20249,20226,100.6).replace('probe-','runc-',1)
        mine=split.slice_trace(self.trace+[stale],UID_A,20226)
        self.assertFalse(any('runc' in l for l in mine))
        self.assertEqual(split.unresolved_names(self.trace+[stale],20226),1)
    def test_foreign_connect_never_leaks(self):
        out=split.slice_trace(self.trace,UID_A,20226)
        self.assertFalse(any('probe-777' in l or 'probe-20300' in l or 'probe-20301' in l for l in out))
    def test_unattributed_connects_are_counted(self):
        bad=['           probe-5       (-------) [001] ..... 1.000000: sys_connect(fd: 7, uservaddr: withheld, addrlen: 10)']
        self.assertEqual(split.unattributed_connects(bad),1)
        self.assertEqual(split.slice_trace(bad,UID_A,5),[])
    def test_stamp_unchanged_by_plain(self):
        line=conn(20249,20226,100.002000)
        self.assertEqual(split.stamp_ns(split.plain(line)),split.stamp_ns(line))
    def test_receivers_by_marker(self):
        rows=[dict(port=1,mono=3,marker='n1-before-32181'),dict(port=1,mono=1,marker='t1/0000/32181'),dict(port=2,mono=2,marker='t2/0000/32182'),dict(port=1,mono=4,error='unmatched')]
        self.assertEqual([r['marker'] for r in split.split_receivers(rows,'n1','t1')],['t1/0000/32181','n1-before-32181'])
    def test_anchor_slice_is_contiguous_and_bounded(self):
        rows=[dict(status='observed',sample=i,t2=dict(monotonic_ns=i*10**7)) for i in range(100)]
        rows[50]=dict(status='timeout',sample=50)
        out=split.slice_anchors(rows,20*10**7,30*10**7,margin_ns=10**7)
        self.assertEqual([r['sample'] for r in out][0],19)
        self.assertEqual([r['sample'] for r in out][-1],31)
        self.assertEqual(len(out),13)
    def test_agent_log_filter(self):
        lines=['startup plan uid=U leaf=5 ok=true','startup connect leaf=5 pid=1 tid=2','startup connect leaf=6 pid=3 tid=4','other','x rgs-1 y']
        self.assertEqual(split.filter_agent_log(lines,'rgs-1','U',5),[lines[0],lines[1],lines[4]])
        self.assertEqual(split.filter_agent_log(lines,'rgs-1','U',None),[lines[0],lines[4]])
    def test_pid_and_leaf_require_a_single_value(self):
        c=[dict(snapshot=dict(before=dict(container='c',pid=7,leaf=9),after=dict(container='c',pid=7,leaf=9)))]
        self.assertEqual((split.pid_of(c,'c'),split.leaf_of(c,'c')),(7,9))
        c.append(dict(snapshot=dict(before=dict(container='c',pid=8,leaf=9))))
        self.assertIsNone(split.pid_of(c,'c'))
if __name__=='__main__':unittest.main()
