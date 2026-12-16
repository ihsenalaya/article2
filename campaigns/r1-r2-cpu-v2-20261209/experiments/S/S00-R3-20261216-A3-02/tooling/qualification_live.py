from launch import stage,r,x,u,check_clock
from restore_scope import before
from controller import gate
import setup,controls,subprocess,sys,time
from protect import filter_trace
gate(x,r)
from startup_check import stage_checked
stage_checked()
stage('setup')
for key in ['sc02','sc03','sc04','sc08']:
    check_clock(r)
    controls.one(key)
    filter_trace(x/'controls'/key)
    stage(key)
while not (r/'audit.ready').exists():
    check_clock(r)
    if (r/'stop').exists():raise RuntimeError('controlled stop')
    time.sleep(1)
subprocess.run([sys.executable,'-Bu',str(u/'live_path.py')],cwd=x,check=True)
