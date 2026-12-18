from device_control import *
import reports
def archive():
 for w in d.glob('*-*'):
  if not (w/'pod-record').is_file():continue
  uid=local(w/'pod-record')['uid']
  require(re.fullmatch('[a-f0-9-]{36}',uid),'uid')
  folder=w/'archive'/uid
  folder.mkdir(mode=0o700,parents=True,exist_ok=True)
  guest='/var/lib/runtime-guard-agent/h100-reports/'+uid
  files=sh('if test -d '+guest+';then cd '+guest+';printf "%s\\n" *.json;fi').decode().splitlines()
  for f in files:
   require(re.fullmatch(r'[0-9]{20}\.(prepared|published)\.json',f),'invalid name')
   reports.persist(folder/f,collector.guest_reader(sh)(uid+'/'+f))
  note('archive-readback',count=len(files),arm=w.name.split('-')[0])
 progress()
if __name__=='__main__':archive()
