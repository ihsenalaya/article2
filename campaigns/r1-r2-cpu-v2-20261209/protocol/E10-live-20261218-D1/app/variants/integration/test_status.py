"""Synthetic status transport checks. No cloud calls or live controls."""
import io
import os
import unittest
from unittest import mock
from pathlib import Path
import tempfile
import stat
from types import SimpleNamespace
import test_integration as example
import status_reader as reader
import status_writer as writer
w=example.w

class Status(unittest.TestCase):
    def setUp(self):
        self.case=example.Joint('test_gate_revocation_and_review')
        self.addCleanup(self.case.doCleanups)
        self.case.setup_cycle('revoke')
        self.assertEqual(self.case.invoke()["broker"],'D.revoked')
        self.ctx=self.case.c.channel.ctx
        self.records=[(self.case.c.root/("tx-"+w.file_name(self.ctx,i))).read_bytes() for i in range(9,13)]

    @classmethod
    def setUpClass(cls):
        example.Joint.setUpClass()

    def test_control_only(self):
        for i,data in enumerate(self.records,9):
            self.assertEqual(reader.status_record(data,self.ctx,i),data)
            for k in ('box','wrapped','plaintext','payload'):
                change=w.readwire(data)
                change['body']['data'][k]='x'
                with self.assertRaises(ValueError):
                    reader.status_record(w.wire(change),self.ctx,i)
            with self.assertRaises(ValueError):
                reader.status_record(data,'f'*64,i)
        item=w.readwire(self.records[2])
        item['body']['data']['broker']['wrapped']='x'
        with self.assertRaises(ValueError):
            reader.status_record(w.wire(item),self.ctx,11)

    def test_stage_and_sequence(self):
        recv=self.case.c
        c=recv.channel
        with mock.patch.object(recv.a,"sh") as sh:
            c.index=7
            c.position=3
            self.assertFalse(writer.send_status(recv,w.file_name(c.ctx,7),b""))
            with self.assertRaises(ValueError):
                writer.send_status(recv,w.file_name(c.ctx,7),b"")
            for c.index,data in enumerate(self.records,9):
                self.assertTrue(writer.send_status(recv,w.file_name(c.ctx,c.index),data))
                with self.assertRaises(ValueError):
                    writer.send_status(recv,w.file_name(c.ctx,c.index),data)
            self.assertEqual(sh.call_count,5)
            self.assertEqual(recv.status_bytes,b''.join(x+b'\n' for x in self.records))

    def test_trailing_and_interruption(self):
        t=SimpleNamespace(index=9,timely=lambda:None,ctx=self.ctx)
        data=self.records[0]+b"\n"
        self.assertEqual(reader.status_next(io.BytesIO(data),t,float("inf"),lambda:False),data[:-1])
        for invalid in [data+data, data+b'a', b'x'*4097]:
            with self.assertRaises(ValueError):
                reader.status_next(io.BytesIO(invalid),t,float('inf'),lambda:False)
        with self.assertRaises(ValueError):
            reader.status_next(io.BytesIO(data),t,float('inf'),lambda:True)
        with self.assertRaises(ValueError):
            reader.status_next(io.BytesIO(data),t,0,lambda:False)

    def test_wrapped_challenge_and_blob_rejected(self):
        for data in self.records[1:3]:
            obj=w.readwire(data)
            obj['body']['data']['request']['lot']=5
            with self.assertRaises(ValueError):
                reader.status_record(w.wire(obj),self.ctx,obj['body']['index'])
        with self.assertRaises(ValueError):
            reader.status_record(b'x'*4097,self.ctx,9)
if __name__=="__main__":
    unittest.main(verbosity=2)
