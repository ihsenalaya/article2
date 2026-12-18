import json,os,sys,subprocess,signal,selectors,hashlib
facts=[]
for mode in ('original','ordered','fault'):
    p=subprocess.Popen(['/usr/sbin/chroot','fs','/usr/bin/python3.12','-IB','/work/check.py',mode],
      env={'HOME':'/tmp','LANG':'C.UTF-8','PATH':'/usr/bin:/bin'},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
    try:
        log=[]
        sel=selectors.DefaultSelector()
        sel.register(p.stdout,selectors.EVENT_READ)
        while True:
            if not sel.select(6):raise TimeoutError(mode)
            raw=p.stdout.readline()
            if not raw:break
            line=raw.decode().strip()
            log.append(line)
            if line.startswith('H0 awaiting retirement '):p.send_signal(signal.SIGTERM)
        code=p.wait(timeout=3)
    finally:
        if p.poll() is None:p.kill();p.wait()
    attempts=[s.split() for s in log if s.startswith('OPEN ')]
    marks=[s for s in log if s.startswith('H0 awaiting retirement ')]
    answer=json.dumps(dict(engine='simulation',labels=['A']))
    if not (code==0 and attempts and any(s[1]=='__init__.py' for s in attempts)):
        raise ValueError([mode,code,log[-10:]])
    assert all(v[-1]==str(int(mode!='original')) for v in attempts)
    if mode=='fault':
        assert not marks and 'H0 held during finalization' in log
    else:
        assert marks==['H0 awaiting retirement '+hashlib.sha256(answer.encode()).hexdigest()] and log.count(answer)==1
        if mode=='ordered':assert log.count('H0 staged '+answer)==1
    facts.append(dict(mode=mode,retirement_markers=len(marks),observations=attempts,simulated=True))
print(json.dumps(facts,sort_keys=True,indent=2))
