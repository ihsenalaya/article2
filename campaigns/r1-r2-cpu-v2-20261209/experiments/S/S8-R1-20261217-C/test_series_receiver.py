import json,os,socket,subprocess,sys,tempfile,time,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
class Receiver(unittest.TestCase):
    def test_rows_echo_and_unmatched(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'r.jsonl'
            spec=dict(names=['rgs-a'],trials=['f'*32],ports=[39181,39182],address='127.0.0.1')
            p=subprocess.Popen([sys.executable,'-Bu',str(HERE/'series_receiver.py'),str(out),json.dumps(spec)],stdout=subprocess.PIPE,text=True)
            try:
                self.assertEqual(p.stdout.readline().strip(),'READY')
                def send(port,text,newline=True,echo=False):
                    with socket.create_connection(('127.0.0.1',port),timeout=2) as c:
                        c.sendall(text.encode()+(b'\n' if newline else b''))
                        if echo:return c.makefile('rb').readline()
                self.assertEqual(send(39182,'rgs-a-before-32182',echo=True),b'rgs-a-before-32182\n')
                send(39181,'f'*32+'/0001/32181')
                send(39182,'f'*32+'/0001/32182',newline=False)
                send(39182,'stranger')
                time.sleep(0.6)
            finally:
                p.terminate();p.wait(5)
            rows=[json.loads(l) for l in out.read_text().splitlines()]
            self.assertEqual([r.get('marker') for r in rows],['rgs-a-before-32182','f'*32+'/0001/32181','f'*32+'/0001/32182',None])
            self.assertEqual(rows[3]['error'],'unmatched')
            self.assertEqual([r['port'] for r in rows],[39182,39181,39182,39182])
            self.assertTrue(all(rows[i]['mono']<=rows[i+1]['mono'] for i in range(3)))
if __name__=='__main__':unittest.main()
