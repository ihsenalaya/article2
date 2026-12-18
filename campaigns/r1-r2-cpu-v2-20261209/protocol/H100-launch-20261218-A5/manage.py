from device_batch import *
import authority,collector,h0profile
def pre():
 progress()
 raw=sh('cd '+path+'; /bin/bash prepare_env.sh',timeout=205,label='cache-test')
 data=json.loads(raw)
 require(data['cc'] and data['secure_boot'] and data['model_checked'] and data['image']['verified'],'cache error')
 saveb(d/'host-cache',data)
 note('cache-verified',devices=len(data['devices']))
 progress()
def transition():
 require(valid()>1100,'not enough rollback time')
 require(collector.baseline(sh)==local(d/'archive-opened-identity'),'boot drift')
 for k in ('grant','withhold'):
  w,=d.glob(k+'-*')
  require(local(w/'post-T-verdict')['valid'] and local(w/'post-T-verdict')['authorized_and_compliant']==(k=='grant'),'device outcome')
  require(len(list(w.glob('archive/*/*.verified')))==len(list(w.glob('archive/*/*.published.json')))>1,'incomplete control chain')
  require((d/('step-'+k+'.rc')).read_text().strip()=='0','probe status')
 m=local(d/'archive-opened-identity')
 require(not any(collector.read_tables(sh,m).values()),'unclean state')
 saveb(d/'device-qualified',{'pass':True,'maps':m['maps']})
 # Retire only this session's ephemeral permit and TPM pin before installing the model controller.
 for f in ('permit','tpm'):
  old=sh('cat /run/rg-h0-agent/'+f+'.json')
  require(json.loads(old)==local(next(d.glob('withhold-*'))/f),'unknown permit')
  sh('mv /run/rg-h0-agent/'+f+'.json '+path+'/device-'+f+'.json')
 progress()
 deadline=local(d/'lease.json')['deadline']-460
 write('switch-deadline',deadline)
 sh('cd '+path+'; /bin/bash session.sh prepare '+str(deadline),timeout=202,label='transition')
 finish()
def finish():
 deadline=local(d/'switch-deadline')
 raw=sh('cd '+path+'; python3 -IB hostcheck.py active '+str(deadline))
 signed=json.loads(raw)
 require(signed['boot']==local(d/'archive-opened-identity')['boot'] and signed['deadline']==deadline,'unexpected config')
 have=local(d/'host-cache')
 for name,expected in signed['binaries'].items():
  candidate=s/'assets'/name
  if name=='observe-assignment':candidate=Path('../H0-ready-7101769f/guest/opt/runtimeguard/h100/observe-assignment')
  require(sha(candidate.read_bytes())==expected,'unexpected guest binary '+name)
 saveb(d/'host-verified',raw)
 saveb(d/'guest-identity',dict(have,network=True,runtime=signed['config']))
 require(collector.baseline(sh)==local(d/'archive-opened-identity'),'agent changed')
 if not (d/'used.db').exists():write('ledger-inode',authority.init_ledger(d/'used.db'))
 note('runtime-protected')
 progress()
def restore():
 if (d/'switch-deadline').exists():
  sh('cd '+path+';bash session.sh restore;systemctl stop rg-a5-restore.timer || true',timeout=180,label='restore')
  note('restored')
 progress()
if __name__=='__main__':
 {'cache':pre,'switch':transition,'finish':finish,'restore':restore}[sys.argv[1]]()
