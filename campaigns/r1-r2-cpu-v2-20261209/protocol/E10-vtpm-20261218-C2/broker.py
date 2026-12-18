"""Receiver for the guarded arm only. No software-signing or bypass endpoint.
The independent verifier supplies a trusted enrollment and a fresh live callback.
The Pod cannot select the public point, expected leaf, policy, evidence tip or arm.
"""
import base64,hashlib,json,sys,sqlite3,subprocess,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
sys.path[:0]=[str(ROOT/'E10-local-20261218-C1'),str(ROOT/'H100-R3-20261217')]
from common import canon, digest, nonce, check, raw, b64, pss, oaep, hashes, rsa, load
from native import PIN, reports, validate_identity, assess, check_companion, sha
from bridge import release_ok,authorize_box,consume

def live_verdict(binary,policy,point,binding,report):
    if isinstance(binary,IsolatedVerifier):
        proc=binary.run(policy,point,binding,report)
        return decode(proc)

    check(sha(binary.read_bytes())==PIN,'verifier drift')
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/'e.json'
        p=Path(d)/'p.json'
        f.write_bytes(report)
        p.write_bytes(policy)
        proc=subprocess.run([str(binary),'-evidence-file',str(f),'-policy-file',str(p),
            '-p256-public-hex',point,'-trust-binding-sha256',binding,
            '-max-age','15s','-max-authorization-age','15s'],capture_output=True,timeout=5)
        return decode(proc)

class IsolatedVerifier:
    def run(self,policy,point,binding,report):raise NotImplementedError

def decode(proc):
        v=reports.strict(proc.stdout)
        sig,=[c for c in v['checks'] if c['name']=='signature']
        check(type(v['valid']) is bool and type(v['authorized_and_compliant']) is bool,'native flags')
        check(not v['valid'] or proc.returncode==0,'verifier failed')
        return dict(valid=v['valid'],authorized_and_compliant=v['authorized_and_compliant'],
                    signature_verified=sig['passed'] is True,failed=[c['name'] for c in v['checks'] if c['passed'] is not True])

def prove(recipient,q):
    return b64(recipient.sign(canon(q),pss(),hashes.SHA256()))

def enrollment_recipient(recipient):
    from common import pub
    return sha(raw(pub(recipient)))

def validate_snapshot(en,point,recipient,policy,report,now,live):
    # live is a trusted controller callback. It must validate fresh platform evidence,
    # verify D -> P, check the pinned identity, and supply the latest independent report.
    snap=live()
    check(snap['expires']>now>=snap['checked']>=now-15,'expired controller observation')
    check(snap['enrollment']==digest(en) and snap['point']==point and snap['policy']==sha(policy)
          and snap['tip']==sha(report) and snap['recipient']==sha(raw(recipient))==en['session']['Recipient'],'controller mismatch')
    for key in ('platform','allocation','certificate','derivation','identity','continuous_chain','enforce'):
        check(snap.get(key) is True,'missing independent '+key)
    check(type(snap.get('active')) is bool,'unknown decision state')
    return snap['active']

def redeem_native(exe,policy,en,point,recipient,request,pending,report,signature,pop,live):
    """External verifier path. No access to decryption keys."""
    now=int(time.time())
    active=validate_snapshot(en,point,recipient,policy,report,now,live)
    status=validate_identity(reports.strict(report),en['session'],en['binding'])
    check_companion(en,point,recipient,request,pending,report,signature,pop)
    result=live_verdict(exe,policy,point,en['binding'],report)
    reason=assess(status,result,int(time.time()))
    if not active:reason='D.revoked'
    if reason=='T.conforming' and active:reason='grant'
    # Counterfactual calculation only. It never wraps or returns a key.
    simulated=reason=='T.violation' and active and result['valid'] and not result['authorized_and_compliant'] and request['lot']==4
    return dict(valid=result['valid'],authorized_and_compliant=result['authorized_and_compliant'],
                signature_verified=result['signature_verified'],reason=reason,
                report_sequence=status['evidenceSequence'],failed=result['failed'],
                same_request_without_T_would_pass=simulated)

class Broker:
    """One external owner. A crash, failed verification or ambiguous response consumes the slot."""
    def __init__(self,journal,exe,en,point,recipient,policy,boxes,keys,live,*,first=1):
        self.db=sqlite3.connect(journal,timeout=2)
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS request(sid TEXT,n INTEGER,lot INTEGER,token TEXT UNIQUE,q BLOB,deadline INTEGER,state TEXT,seq INTEGER,reason TEXT,PRIMARY KEY(sid,n),UNIQUE(sid,lot))')
        self.db.execute('CREATE TABLE IF NOT EXISTS session(sid TEXT PRIMARY KEY,challenge TEXT UNIQUE,context TEXT)')
        self.en=reports.strict(canon(en))
        self.sid=en['session']['ID']
        self.point,self.recipient,self.policy=point,recipient,policy
        self.live,self.exe=live,exe if isinstance(exe,IsolatedVerifier) else Path(exe)
        self.keys,self.boxes=keys,boxes
        self.first=first
        check(type(first) is int and 1<=first<=10 and set(boxes)==set(keys)=={str(k) for k in range(1,11)},'catalog')
        check(len({keys[str(i)] for i in range(1,11)})==10 and all(len(k)==32 for k in keys.values()),'unique AES-256 keys')
        check(sha(raw(recipient))==en['session']['Recipient'] and isinstance(load(recipient),rsa.RSAPublicKey)
              and load(recipient).key_size>=2048,'decryption recipient')
        check(en['session']['KeyName'].startswith('000b') and len(en['session']['KeyName'])==68,'certified key name')
        with self.db:
            self.db.execute('INSERT INTO session VALUES(?,?,?)',(self.sid,en['challenge'],digest(en)))
    def ask(self,lot):
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            prior=self.db.execute('SELECT n,state FROM request WHERE sid=? ORDER BY n DESC LIMIT 1',(self.sid,)).fetchone()
            check(not prior or prior[1]=='delivered','no new request after pending or failed slot')
            n=prior[0]+1 if prior else 1
            check(type(lot) is int and lot==self.first+n-1 and 1<=lot<=10,'lot order')
            q=dict(session=self.sid,sequence=n,lot=lot,arm='guard',nonce=nonce(),box_digest=digest(self.boxes[str(lot)]))
            self.db.execute('INSERT INTO request VALUES(?,?,?,?,?,?,?,?,?)',(self.sid,n,lot,q['nonce'],canon(q),time.monotonic_ns()+15_000_000_000,'pending',None,None))
        return q
    def redeem(self,q,report,signature,pop):
        check(q.get('session')==self.sid,'session')
        token=q['nonce']
        with self.db:
            cur=self.db.execute("UPDATE request SET state='received' WHERE sid=? AND token=? AND state='pending'",(self.sid,token))
            check(cur.rowcount==1,'unknown or spent challenge')
            data,deadline=self.db.execute('SELECT q,deadline FROM request WHERE token=?',(token,)).fetchone()
        pending=reports.strict(data)
        try:
            check(time.monotonic_ns()<deadline,'challenge expired')
            check(canon(q)==data and digest(self.boxes[str(q['lot'])])==q['box_digest'],'pending request mismatch')
            verdict=redeem_native(self.exe,self.policy,self.en,self.point,self.recipient,q,pending,report,signature,pop,self.live)
            latest=self.db.execute('SELECT max(seq) FROM request WHERE sid=?',(self.sid,)).fetchone()[0] or 0
            check(verdict['report_sequence']>latest,'stale report tip')
            ok=release_ok(verdict)
            out=dict(id=digest(q),verdict=verdict,delivered=False)
            if ok:
                check(validate_snapshot(self.en,self.point,self.recipient,self.policy,report,int(time.time()),self.live),'revoked before wrap')
                wrapped=load(self.recipient).encrypt(self.keys[str(q['lot'])],oaep(q))
                check(time.monotonic_ns()<deadline,'delivery expired')
                out.update(delivered=True,wrapped=b64(wrapped))
            with self.db:
                self.db.execute('UPDATE request SET state=?,seq=?,reason=? WHERE token=?',('delivered' if ok else 'denied',verdict['report_sequence'],verdict['reason'],token))
            return out
        except Exception as exc:
            with self.db:
                self.db.execute("UPDATE request SET state='failed', reason=? WHERE token=?",(type(exc).__name__,token))
            raise
    def close(self):
        self.db.close()
