"""Positive repeat, then a separate negative control. Both excluded from the roster."""
from hygiene import *
import fcntl
with (private/'runner.lock').open('a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    for n,case,field in [(1,'calibration','none'),(2,'status','D.status.decision')]:
        tag='check-%02d'%n
        d=here/'calibration'/tag
        if n==1 and d.exists():
            sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
            assert (here/'between/check-01-after.json').is_file()
            continue
        boundary(tag,'before')
        name=trial(dict(slot='pilot',case=case,changed_field=field),d)
        fetch(name,d)
        read=lambda f:json.loads((d/f).read_bytes())
        assert read('end.json')['alive'] and read('pod-before.json')==read('pod-after.json')
        assert read('issuer.json')['token_sha256']==read('D-before.json')['token_sha256']
        arrivals=[json.loads(line)['marker'] for line in (d/'receiver.jsonl').read_text().splitlines()]
        assert len(arrivals)==4 and name+'-before' in arrivals
        if n==1:assert name+'-after' in arrivals
        else:
            assert name+'-after' not in arrivals and read('T-after.json')['status']['authorizationState']=='revoked'
            assert read('end.json')['window_ns']>=10**10
            assert json.loads((d/'client.jsonl').read_text().splitlines()[-1])['errno']==1
            assert empty(read('maps-after.json'))
        write(d/'SHA256SUMS',sp.check_output(['sha256sum',*sorted(x.name for x in d.iterdir())],cwd=d))
        sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=d,check=True)
        from verify_private import check
        check(d,private)
        retire(name)
        boundary(tag,'after',name)
        print(tag,case,'passed, empty rule tables',flush=True)
