"""Synthetic-only tests for f4_worker. No access to Linux BPF, CRI, Pods or VMs."""
import base64
from itertools import count
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import f4_worker as m
from f4_worker_replay import verify_capture

UID = '12345678-9999-4777-a666-555500001234'
AGENT = 'fedcba98-7654-4abc-8123-fad00000feee'
CID = 'a' * 64
CG = 567
LEAF = '/kubepods.slice/kubepods-besteffort-pod'+UID.replace('-', '_')+'.slice/cri-containerd-'+CID+'.scope'
MAPS = {k: i+50 for i, k in enumerate(m.MAPS)}
ARGV = ['/perf-workload', '--op=exec', '--n=1500', '--concurrency=1']


def request():
    return dict(op='run', session='test', attempt='fixture', namespace='run-rgs-f4-123456abcdef',
                uid=UID, cid=CID, agent_uid=AGENT, argv=ARGV, user_mask='0-1', observation='ON')


def bpf_data():
    fields = dict.fromkeys(m.DEFAULTS, 0)
    fields.update(enforcement_mode=0, benchmark_mode=0, _pad=[0, 0])
    progs = [dict(id=i, name=k, type='tracepoint', map_ids=list(MAPS.values()))
             for i, k in enumerate(m.HOOKS, 10)]
    links = [dict(id=20+i, type='perf_event', prog_id=q['id']) for i, q in enumerate(progs)]
    maps = [dict(id=mid, name=k, type='percpu_array' if k == 'event_counters' else 'hash',
                 max_entries=4 if k == 'event_counters' else 4096) for k, mid in MAPS.items()]
    config = [dict(key=CG, value=fields)]
    counts = [dict(key=j, values=[dict(cpu=i, value=i if j < 2 else 0) for i in reversed(range(8))])
              for j in range(4)]
    replies = {('prog','show'):progs, ('map','show'):maps, ('link','show'):links, ('perf','show'):[]}
    for k, mid in MAPS.items():
        replies[('map','dump','id', str(mid))] = (
            config if k == 'cgroup_configs' else counts if k == 'event_counters' else [])
    return replies


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.data = bpf_data()
        self.req = request()
        self.out = dict(raw={})
        self.patch('bpf', lambda *args: self.data[args])
        self.patch('now', count(100).__next__)

    def patch(self, name, value):
        p = patch.object(m, name, value)
        p.start()
        self.addCleanup(p.stop)

    def test_only_the_benchmark_is_executable(self):
        m.validate(self.req)
        for args in (ARGV[:3], ['/bin/true'], ARGV + ['--role=test'], [*ARGV[:-1], '--concurrency=0']):
            with self.assertRaises(ValueError):
                m.validate(dict(self.req, argv=args))

    def test_profile_and_paths(self):
        self.assertTrue(m.path_matches(LEAF, UID, CID))
        for bad in (LEAF + '/other', '/outside' + LEAF, '/kubepods.slice/..'+LEAF):
            self.assertFalse(m.path_matches(bad, UID, CID))
        self.assertTrue(m.in_mask('0,1', '0-1'))
        self.assertTrue(m.in_mask('1-3,7', '0-7'))
        self.assertFalse(m.in_mask('1-2', '0-1'))
        self.assertFalse(m.in_mask('8', '0-7'))

    def test_resolve_maps_from_attached_programs(self):
        self.data['map', 'show'].append(dict(name='event_counters', id=999))
        self.assertEqual(m.attached({})[1], MAPS)
        self.data['link', 'show'].pop()
        with self.assertRaisesRegex(ValueError, 'attachments'):
            m.attached({})

    def test_missing_counter_map_in_one_program(self):
        self.data['prog', 'show'][0]['map_ids'].remove(MAPS['event_counters'])
        with self.assertRaisesRegex(ValueError, 'different audit maps'):
            m.attached({})

    def test_counter_cpu_order(self):
        r = m.counter_values({}, MAPS['event_counters'])
        self.assertEqual(r['generated'], list(range(8)))
        self.assertEqual(r['lsm_hook_entered'], [0]*8)

    def test_matching_entry(self):
        self.assertTrue(m.binding({}, MAPS, CG)['policy_matches'])
        self.assertFalse(m.binding({}, MAPS, CG)['deny_override_present'])
        self.assertIsNone(m.binding({}, MAPS, CG+1))
        raw = self.data['map','dump','id',str(MAPS['cgroup_configs'])][0]
        for k in (*m.DEFAULTS, 'benchmark_mode', 'enforcement_mode', 'deny_override'):
            raw['value'][k] = 1
            self.assertFalse(m.binding({}, MAPS, CG)['policy_matches'])
            raw['value'][k] = 0

    def test_no_hidden_rules(self):
        rows = self.data['map','dump','id',str(MAPS['exec_rules'])]
        rows.append(dict(key=dict(cgroup_id=CG+1)))
        self.assertTrue(m.binding({}, MAPS, CG)['policy_matches'])
        rows.append(dict(key=dict(cgroup_id=CG)))
        self.assertFalse(m.binding({}, MAPS, CG)['policy_matches'])

    def test_byte_config(self):
        key = list(CG.to_bytes(8, 'little'))
        row = dict(key=key, value=['0x00']*8)
        self.assertEqual(m.config(row, CG)['mode'], 'audit')
        row['value'][-1] = '0x01'
        with self.assertRaisesRegex(ValueError, 'padding'):
            m.config(row, CG)

    def test_failed_map_read_is_not_absence(self):
        self.data['map','dump','id',str(MAPS['cgroup_configs'])] = {'error':'failed'}
        with self.assertRaisesRegex(ValueError, 'enumeration'):
            m.binding({}, MAPS, CG)

    def test_cleanup_inert_retained_entry(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'other').mkdir()
            self.patch('CG', root)
            req = dict(self.req, cgroup_path=LEAF, config_map_id=MAPS['cgroup_configs'], cgroup=CG)
            m.cleanup(req, self.out)
            self.assertTrue(self.out['binding_absent'])
            self.assertFalse(self.out['entry_absent'])
            (root/LEAF[1:]).mkdir(parents=True)
            m.cleanup(req, self.out)
            self.assertFalse(self.out['binding_absent'])

    def test_no_second_invocation_after_capture_failure(self):
        launch = Mock(returncode=0)
        launch.communicate.return_value = (b'{"answer": 1}\n', b'diagnostic\n')
        self.out.update(raw=dict(executable={}), cgroup=CG, cgroup_path=LEAF)
        with patch.object(m.subprocess, 'Popen', return_value=launch) as popen, \
             patch.object(m, 'detect', side_effect=ValueError('not observed')), \
             patch.object(m, 'photograph'), patch.object(m, 'read_cri'):
            with self.assertRaisesRegex(ValueError, 'not observed'):
                m.invoke(self.req, self.out)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0], [*m.w.CRI, 'exec', CID, *ARGV])
        self.assertEqual(base64.b64decode(self.out['stdout_b64']), b'{"answer": 1}\n')
        self.assertEqual(base64.b64decode(self.out['stderr_b64']), b'diagnostic\n')

    def capture(self, tracked):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        proc, cg = root/'proc', root/'cgroup'
        self.patch('CG', cg)
        self.patch('PROC', proc)
        (proc/'102').mkdir(parents=True)
        (proc/'102'/'cmdline').write_bytes(b'/bin/sleep\0' + b'3600\0')
        folder = cg / LEAF[1:]
        folder.mkdir(parents=True)
        (cg/'ignored').mkdir()
        group = folder.stat().st_ino
        configs = self.data['map', 'dump', 'id', str(MAPS['cgroup_configs'])]
        if tracked:
            configs[0]['key'] = group
        else:
            configs.clear()
        topology = dict(online='0-7', reader_mask='0-1', azure_mask='0-1', siblings='0-1',
                        slices=dict.fromkeys(m.w.profile.SLICES, '0-1'))
        agent_group = '/kubepods.slice/kubepods-pod' + AGENT.replace('-', '_') + '.slice/agent'
        agent = dict(cgroup=agent_group, pid=101, start_ticks=99, mask='0-1', tid=101)
        holder = dict(cgroup=LEAF, pid=102, start_ticks=100, mask='0-1', tid=102)
        gen = dict(cgroup=LEAF, pid=103, start_ticks=101, mask='0-1', tid=103)
        key = dict(inode=57, device=1, size=92309)

        def photo(session, phase, attempt, seq):
            tasks = [agent, holder]
            if phase == 'during':
                tasks.append(gen)
            return dict(node=m.TARGET, boot_id=AGENT, session=session, phase=phase, attempt=attempt,
                        seq=seq, read_ns=[m.now(), m.now()], clock='CLOCK_MONOTONIC', initial=topology,
                        final=topology, tasks=tasks, kernel_threads=10, exited=0, vanished=[])

        def detect(group, command, executable, launch):
            return dict(pid=103, start_ticks=101, mask='0-1', path=LEAF, executable=key,
                        argv=ARGV, read_ns=[m.now(), m.now()])

        def cri(namespace):
            return [m.now(), m.now()], [dict(cid=CID, uid=UID, state='CONTAINER_RUNNING', attempt=0)]

        launch = Mock(returncode=0)
        launch.communicate.return_value = (b'{}\n',b'')
        self.patch('binary', lambda holder: dict(key, sha256=m.PIN))
        self.patch('detect', detect)
        req = dict(self.req, observation='ON' if tracked else 'OFF')
        with patch.object(m.subprocess, 'Popen', return_value=launch), \
             patch.object(m.w, 'stamp', return_value=dict(node=m.TARGET, boot_id=AGENT, clock='CLOCK_MONOTONIC')), \
             patch.object(m.w, 'photo', side_effect=photo), patch.object(m.w, 'containers', side_effect=cri), \
             patch.object(m.w, 'find_agent', return_value=m.w.leader(agent)):
            m.observe(req, self.out)
            self.out['ok'] = True
            folder.rmdir()
            reply = dict(raw={}, ok=True)
            query = dict(op='cleanup', uid=UID, cid=CID, cgroup_path=LEAF,
                         config_map_id=MAPS['cgroup_configs'], cgroup=group)
            m.observe(query, reply)
        return self.out, reply

    def test_worker_replay(self):
        run, cleanup = self.capture(True)
        audit = verify_capture(run, cleanup, True)
        self.assertEqual(audit['thread_reads'], 7)
        self.assertTrue(audit['retained_config'])
        self.assertFalse(audit['deny_override_present'])
        run['profiles'][0]['counters']['generated'][0] = 4
        with self.assertRaisesRegex(ValueError, 'counter replay'):
            verify_capture(run, cleanup, True)

    def test_worker_replay_off(self):
        run, cleanup = self.capture(False)
        audit = verify_capture(run, cleanup, False)
        self.assertFalse(audit['retained_config'])
        self.assertIsNone(audit['deny_override_present'])
        run['raw']['samples'][1]['config']['cgroup_keys'].append(run['cgroup'])
        with self.assertRaisesRegex(ValueError, 'key count'):
            verify_capture(run, cleanup, False)

    def test_worker_replay_identity(self):
        run, cleanup = self.capture(True)
        run['raw']['generator']['pid'] += 1
        with self.assertRaisesRegex(ValueError, 'provenance'):
            verify_capture(run, cleanup, True)

    def test_worker_replay_outside_mask(self):
        run, cleanup = self.capture(True)
        run['raw']['samples'][1]['sample']['tasks'][-1]['mask'] = '0-7'
        with self.assertRaisesRegex(ValueError, 'user thread affinity'):
            verify_capture(run, cleanup, True)
