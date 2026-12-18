"""One acquisition path. Twelve calibration slots and a remotely verified freeze precede the formal slots."""
from launch import stage,r,x,subprocess,sys,time,check_clock
from controller import gate,preflight,freeze,get,sha,require
import rexec,rcfg
from pathlib import Path
import threading,os,json
def publish(root,slot):
    assert x==root
    subprocess.run(['bash',r/'checkpoint.sh',slot],check=True)
    ref=subprocess.check_output(['git','rev-parse','HEAD'],cwd=x,text=True).strip()
    require((r/'published').read_text().splitlines()[-1].split()[1]==ref,'checkpoint readback')
    if slot=='freeze':
        tree=subprocess.check_output(['git','show',ref+':'+str(x.relative_to(Path(os.environ['G'])))+'/freeze.sha256'],cwd=x)
        require(tree==(x/'freeze.sha256').read_bytes(),'freeze blob')
        with (r/'remote-freeze').open('x') as out:out.write(sha(x/'freeze.sha256'))
def run():
    gate(x,r)
    require(check_clock(r)+rcfg.PILOT_BUDGET_S<rcfg.FORMAL_START_LIMIT_S,'insufficient preflight time')
    pilots=rexec.run_pilots(x,r,stage)
    print(json.dumps(pilots,sort_keys=True),flush=True)
    publish(x,'pilots')
    freeze(x,r)
    publish(x,'freeze')
    preflight(x,r)
    stage('frozen')
    print(rexec.execute(x,r,publish,stage),flush=True)
    publish(x,'acquisition complete')
if __name__=='__main__':run()
