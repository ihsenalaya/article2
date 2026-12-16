import tempfile
import unittest
from lifecycle import journal, prepare_bundle, position, SLOTS

class OfflineSafety(unittest.TestCase):
    def test_hook(self):
        spec = dict(hooks={'createRuntime':[dict(path='/other')]})
        new = prepare_bundle(spec,'revision','managed')
        self.assertEqual(len(new['hooks']['createRuntime']),2)
        self.assertEqual(new,prepare_bundle(new,'revision','managed'))
        self.assertEqual(spec,prepare_bundle(spec,'baseline','managed'))
        self.assertEqual(spec,prepare_bundle(spec,'revision','outside'))
        with self.assertRaises(ValueError):
            prepare_bundle(new,'baseline','managed')
        with self.assertRaises(ValueError):
            prepare_bundle(spec,'revision','unknown')
        new['hooks']['createRuntime'][0]['timeout'] = 1
        with self.assertRaises(ValueError):
            prepare_bundle(new,'revision','managed')

    def test_recovery(self):
        r = dict(step='reserved',slot='S-001',trial='a'*32)
        with tempfile.TemporaryDirectory() as d:
            with journal(d) as (state,append):
                self.assertEqual(state,('next','S-001'))
                append(r)
                with self.assertRaises(BlockingIOError):
                    with journal(d):
                        pass
            with journal(d) as (state,append):
                self.assertEqual(state,('reconcile','S-001'))
                with self.assertRaises(ValueError):
                    append(r)
                self.assertEqual(append(dict(r,step='hold',record_sha256='0'*64)),('hold',None))
                with self.assertRaises(ValueError):
                    append(dict(r,slot='S-002',trial='b'*32))

    def test_full_roster(self):
        events = []
        for i,slot in enumerate(SLOTS):
            e = dict(slot=slot,trial=f'{i:032x}',step='reserved')
            events += [e,dict(e,step='sealed',record_sha256='0'*64)]
        self.assertEqual(position(events),('closed',None))
        with self.assertRaises(ValueError):
            position(events+[events[0]])
