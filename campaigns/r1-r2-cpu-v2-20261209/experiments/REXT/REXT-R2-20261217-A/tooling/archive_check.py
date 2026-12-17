"""Private archive admission. No cloud calls or live credentials in the output."""
import os,stat,tempfile,json,hashlib,secrets,uuid
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

def check(home, create=False):
    vault=home/'vault'
    key=home/'archive.key'
    for d in (home,vault):
        if not (d.is_dir() and not d.is_symlink() and d.stat().st_uid==os.getuid() and stat.S_IMODE(d.stat().st_mode)==0o700):
            raise ValueError('insecure directory')
    if any(vault.iterdir()):raise ValueError('vault in use')
    if create:
        with os.fdopen(os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
            f.write(secrets.token_bytes(32))
            f.flush()
            os.fsync(f.fileno())
        fd=os.open(home,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    if not (key.is_file() and not key.is_symlink() and key.stat().st_uid==os.getuid() and key.stat().st_nlink==1 and stat.S_IMODE(key.stat().st_mode)==0o600 and key.stat().st_size==32):
        raise ValueError('archive key unavailable or insecure')
    return AESGCM(key.read_bytes())

def exercise(home,create=False):
    import orchestrate as issuer
    c=check(home,create)
    assert issuer.private==home and __debug__
    uid=str(uuid.uuid4())
    def fake(cmd):
        if cmd=='-n default get svc kubernetes -ojson':return b'{"spec":{"clusterIP":"192.0.2.1"}}'
        if cmd.startswith('get node '):return b'{"status":{"addresses":[{"type":"InternalIP","address":"192.0.2.2"}]}}'
        raise ValueError('unexpected request')
    with tempfile.TemporaryDirectory(dir=home,prefix='offline-') as name:
        d=Path(name)
        sealed=home/'vault'/(d.name+'-g01.gcm')
        with patch.object(issuer,'kub',fake):
            issuer.mint('rgs-offline-archive',uid,1001,1,d)
        data=sealed.read_bytes()
        expected=json.loads((d/'issuer-g01.json').read_bytes())
        aad='/'.join([issuer.here.name,d.name,uid,'g01']).encode()
        raw=c.decrypt(data[:12],data[12:],aad)
        h=lambda b:hashlib.sha256(b).hexdigest()
        assert h(data)==expected['archive_sha256'] and h(raw)==expected['token_sha256']
        assert expected['verified'] and expected['uid']==json.loads(raw)['payload']['pod_uid']==uid
        try:c.decrypt(data[:12],data[12:],aad+b'X')
        except InvalidTag:pass
        else:raise ValueError('identity binding')
        sealed.unlink()
    check(home)
    return dict(offline=True,real_starts=0,issuer_signature=True,durable_readback=True,wrong_identity_rejected=True)
if __name__=='__main__':
    import sys
    assert sys.argv[1:] in ([],['--init'])
    print(json.dumps(exercise(Path(os.environ['R']),bool(sys.argv[1:])),sort_keys=True))
