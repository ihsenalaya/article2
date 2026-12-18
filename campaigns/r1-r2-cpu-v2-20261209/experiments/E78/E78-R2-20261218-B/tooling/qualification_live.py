from launch import stage,r,x,u,check_clock
from controller import gate
import setup,subprocess,sys,time
gate(x,r)
from startup_check import stage_checked
stage_checked()
stage('setup')
subprocess.run(['bash',r/'checkpoint.sh','stage and scope checks'],check=True)
