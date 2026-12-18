"""Exercise the channel drain without loading host configuration or opening SSH."""
import ast,os,time,unittest
from pathlib import Path
from unittest.mock import patch

class TestDrain(unittest.TestCase):
    def test_exit_before_eof(self):
        class Channel:
            closed=False
            eof_received=False
            pieces=[b'a'*196608]
            def shutdown_write(self):pass
            def recv_ready(self):return bool(self.pieces)
            def recv(self,n):return self.pieces.pop(0)
            def recv_stderr_ready(self):return False
            def exit_status_ready(self):return True
            def recv_exit_status(self):return 0
            def close(self):self.closed=True
            def tick(self,_):
                if not self.eof_received:
                    self.pieces.append(b'last')
                    self.eof_received=True
        ch=Channel()
        src=ast.parse(Path(__file__).with_name('transport.py').read_text())
        src.body=[fn for fn in src.body if isinstance(fn,ast.FunctionDef) and fn.name=='ssh']
        test=dict(time=time,os=os,channel=lambda *args:ch)
        exec(compile(src,'transport.py','exec'),test)
        with patch.object(time,'sleep',ch.tick):
            self.assertEqual(test['ssh']('stub','read'),b'a'*196608+b'last')
        self.assertTrue(ch.closed)
