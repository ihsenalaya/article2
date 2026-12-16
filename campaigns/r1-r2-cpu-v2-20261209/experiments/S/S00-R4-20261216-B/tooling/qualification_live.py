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
from control_reads import check
from arm_scope import commit
commit(x/'controls-replay.json',check(x))
subprocess.run([sys.executable,'-B',r/'stagepub.py','controls-replay.json','pre-enrollment'],cwd=x,check=True)
subprocess.run(['bash',r/'checkpoint.sh','preflight and scope controls'],check=True)
check_clock(r)
subprocess.run([sys.executable,'-Bu',str(u/'live_path.py')],cwd=x,check=True)
