"""Freeze the profiles: one JSON with, per application, the executables and the IPv4 destinations of the profiling run (e5apps.RUNS[0]).
For Nginx the load tool runs in a second Pod without policy, so its executable and its connections are not part of the application profile."""
import json,sys
from pathlib import Path
import e5apps
LOAD_EXECS=dict(nginx=['/usr/bin/wrk'])
def build(prof_dir):
    out={}
    for app in e5apps.APPS:
        p=json.loads((Path(prof_dir)/(app+'-profile.json')).read_text())
        assert p['app']==app and p['run']=='profile'
        execs=[e for e in p['exec'] if e not in LOAD_EXECS.get(app,[])]
        conns=[] if app in LOAD_EXECS else p['connect']
        out[app]=dict(dev=sorted(p['dev']),exec=sorted(execs),connect=sorted([list(c) for c in conns]),profile_success=p['success'],load_exec=LOAD_EXECS.get(app,[]))
    return out
if __name__=='__main__':
    data=build(sys.argv[1])
    Path(sys.argv[2]).write_text(json.dumps(data,indent=1,sort_keys=True)+'\n')
    for a,v in data.items():print(a,v['exec'],v['connect'],v['dev'])
