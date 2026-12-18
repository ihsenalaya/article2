"""Linux-only adapter. Called by the private lease owner, never from a public replay.
No subscription, credentials, executable command line or resource targets are embedded.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from integrated import run_step,need,record

class LocalSequence:
    def __init__(self,controller,admission,confirm):
        self.api=controller
        self.admission=admission
        self.d=controller.d
        self.u=controller.s
        self.confirm=confirm
        self.watch=None
        self.signer=None
    def preflight(self):
        c=self.api
        a=self.admission
        g=a.g
        need(a.au.gate.manifest()==a.STACK and a.au.gate.h0.IMAGE==g.IMAGE,"controller pin")
        need(c.ALLOWED=={c.GPU} and a.d==self.d and a.path==c.path and self.d!=c.prior,"scope")
        need(c.local(c.prior/'view.json')['status']=="PowerState/deallocated" and
             (c.prior/'off').is_file() and (c.prior/'stop').is_file(),"previous owner")
        for folder in (self.u/'verified',self.u/'assets/verified'):
            g.verify_stack(folder,a.STACK)
        for name in ('verify-evidence','check-bundle'):
            need(os.access(c.ctrl/'bin'/name,os.X_OK),'verifier missing')
        need((self.u/'assets/stack-pin').read_text()==a.STACK and
             (self.u/'assets/guard6.py').read_bytes()==(self.u/'guard6.py').read_bytes(),'host pin')
        need(c.local(c.repo/'build.json')==c.local(self.u/'frozen-build.json'),'agent build')
        for f in ('prepare_env.sh','session.sh','activate.sh.txt'):
            subprocess.run(['bash','-n',self.u/f],check=True)
        subprocess.run(['sha256sum','--quiet','-c','assets.sha256'],cwd=self.u/'assets',check=True)
        # Rehearse imports in fresh children from the Linux supervisor, before billing.
        for mod in ('check4','manage','admit6','device_batch'):
            code=("import sys;from pathlib import Path;import "+mod+" as m;"
                  "assert Path(m.__file__).resolve().parent==Path(sys.argv[1]).resolve();"
                  "assert m.d==Path(sys.argv[2])")
            subprocess.run([sys.executable,'-B','-c',code,self.u,self.d],check=True,timeout=30)
        need(not (self.d/'lease.json').exists(),'preflight cannot acquire')
    def child(self,arg,name):
        with (self.d/(name+'.log')).open("xb") as out,(self.d/(name+'.err')).open('xb') as err:
            return subprocess.Popen([sys.executable,'-B',self.u/'commissioning_private.py',arg],
                       stdout=out,stderr=err,start_new_session=True,stdin=subprocess.DEVNULL)
    def wait_marker(self,worker,marker,limit):
        deadline=time.monotonic()+limit
        while not (self.d/marker).is_file():
            need(worker.poll() is None and time.monotonic()<deadline and not (self.d/'off').exists(),
                 'worker failed before '+marker)
            time.sleep(.25)
    def start_and_confirm(self):
        self.signer=self.child("bao","bao")
        self.wait_marker(self.signer,'bao-connection',20)
        need((self.d/'decision.pub').is_file(),'signer unavailable')
        self.watch=self.child("watch","main")
        self.wait_marker(self.watch,'inspect',600)
        need(b'workloads up' in (self.d/'activate.out').read_bytes(),'activation failed')
    def guard(self,stage):
        need(self.watch.poll() is None and self.signer.poll() is None,'controller stopped')
        self.admission.check_guard()
        c=self.api
        l=c.local(self.d/'lease.json')
        need(l['name']==c.GPU and l['deadline']<=l['expires']-900 and
             l['expires']-l['start']<=2700 and l['usd']<=5.24 and
             l['per_hour']*(l['expires']-l['start'])/3600<=l['usd'],'budget drift')
        need(c.valid()>dict(cache=1000,switch=1100,vllm=820).get(stage,380),'time reserve')
    def step(self,stage):
        run_step(self.d,self.u,stage)
    def results(self):
        a=self.admission
        need(a.local(self.d/'comparison.json')['numerical_controls']==4,'missing comparison')
        for engine in ('transformers','vllm'):
            w,=self.d.glob(engine+'-*')
            a.g.close_reports(a.local(w/'end-to-end'))
            a.g.validate_result(engine,a.local(w/'result'),a.au.gate.h0)
            a.g.check_output(engine,(w/'logs').read_bytes(),complete=True)
            need((w/'removed-00.json').exists() and (w/'removed-01.json').exists(),'retirement absent')
    def stop_and_verify(self):
        if self.watch is not None:
            (self.d/'stop').touch(exist_ok=True)
            try:
                status=self.watch.wait(timeout=860)
            finally:
                # The adapter's targeted emergency release and instance view are independent
                # of the watcher's exit status and never depend on the caller's terminal.
                self.confirm()
            need(status==0 and (self.d/'off').is_file() and
                 self.api.local(self.d/'view.json')['status']=='PowerState/deallocated','unconfirmed release')
        elif self.signer is not None and self.signer.poll() is None:
            self.signer.terminate()
