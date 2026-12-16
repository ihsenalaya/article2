"""Private local positive TCP control for the long-lived witness binary."""
import hashlib,ipaddress,json,socket,subprocess as sp,threading,sys
from pathlib import Path
assert hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()==json.loads(Path(__file__).with_name('images.json').read_text())['client_sha256']
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    s.listen(1)
    def ack():
        with s.accept()[0] as c:
            marker=c.makefile('rb').readline()
            assert marker==b'rgp-local-before\n'
            c.sendall(marker)
    t=threading.Thread(target=ack,daemon=True);t.start()
    results=[json.loads(line) for line in sp.check_output([sys.argv[1],'127.0.0.1:'+str(s.getsockname()[1])],
             input=b'rgp-local-before\nrgp-local-exec\n',timeout=6).splitlines()]
    assert len({r['pid'] for r in results})==1 and results[0]['ready'] and len(results)==3
    assert all(r['ok'] and r['end']>=r['start'] for r in results[1:])
    print('Local TCP and benign exec controls passed')
