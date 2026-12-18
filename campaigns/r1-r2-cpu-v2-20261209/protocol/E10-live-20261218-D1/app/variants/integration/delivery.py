"""External one-pod E10 transaction controller. No fallback or implicit releases."""
import sys,os,time,pathlib,subprocess,re,shlex,json,hashlib,concurrent.futures,threading
import e10_channel,e10_broker,live_gate
from pathlib import Path
LAUNCH='/run/rg-h0/launch'
def keep(f,obj):
 with f.open('xb') as h:
  h.write(obj if isinstance(obj,bytes) else e10_channel.w.wire(obj));h.flush();os.fsync(h.fileno())
def require(ok,why):
 if not ok: raise ValueError(why)
class Cycle:
 def __init__(self,a,w,record,pins,public,o):
  self.a,self.w,self.record,self.pins,self.public=a,w,record,pins,public
  self.root=w/'transaction';self.root.mkdir(mode=0o700)
  keep(self.root/'verifier-pub', self.public.public_key().public_bytes_raw())
  self.live=self.broker=self.channel=self.task=None
  self.stopping=threading.Event()
  self.restore=None
  self.executor=concurrent.futures.ThreadPoolExecutor(1)
  self.pr=shlex.join([a.session,record['uid'],str(int(o['Cgroup']))])
  self.cmd='cd '+a.path+'; python3 -IB e10_workload.py '
  self.secret=True
  self.tip=-1
  self.plan=a.local(a.d/os.environ['RG_E10_CYCLE'])
  require(self.plan['uid_slot']==os.environ['RG_E10_CYCLE'] and self.plan['engine']=='vllm','unplanned cycle')
  keep(self.root/'spec',self.plan)
 def enroll(self):
  a=self.a
  self.recipient=a.sh(self.cmd+'--provision '+LAUNCH+' '+self.pr,timeout=6).decode().strip()
  self.restore=live_gate.install_recipient(a.assignment_control,self.recipient,self.record['uid'],a.session,a)
  keep(self.root/'enrolled',dict(recipient=self.recipient,session=a.session,uid=self.record['uid']))
 def bind(self):
  self.live=live_gate.Gate(self.a,self.w,self.record,self.pins,self.recipient)
 def configure(self,ctx):
  d=self.a.d
  deadline=int(min(self.a.local(self.w/'payload')['expires_at'],time.time()+420,self.a.local(d/'switch-deadline')-130))
  ctx.update(e10=dict(recipient=self.recipient,schedule=self.plan['rows'],deadline=deadline))
  self.channel=e10_channel.ControllerChannel(ctx,self.public,self.send,self.recv)
  keep(self.root/'expected',ctx)
 def discard(self):
  if self.secret:
   name=e10_channel.w.key_name(self.a.session,self.record['uid'],self.a.local(self.w/'observation')['Cgroup'])
   self.a.sh('if test -e '+LAUNCH+'/'+name+';then '+self.cmd+'--discard '+LAUNCH+' '+self.pr+';fi; test ! -e '+LAUNCH+'/'+name,timeout=6)
   self.secret=False
 def send(self,name,data):
  self.a.check_guard()
  require(re.fullmatch('e10-[a-f0-9]{64}-[0-9]+[.]json',name) and not self.stopping.is_set(),'invalid frame')
  keep(self.root/('tx-'+name),data)
  h=hashlib.sha256(data).hexdigest()
  self.a.sh('cd '+LAUNCH+';test ! -e '+name+';f=$(mktemp);cat >"$f";test "$(sha256sum "$f" | cut -d" " -f1)" = '+h+';chmod 0444 "$f";mv -T "$f" '+name,data,timeout=5)
 def recv(self,index):
  end=time.monotonic()+(35 if self.task is not None else 5)
  while time.monotonic()<end and not self.stopping.is_set():
   self.a.check_guard()
   data=self.a.kub('-n rg-h0 logs '+self.record['pod'],timeout=5)
   result=e10_channel.extract(data,index)
   if result:
    keep(self.root/('rx-%04d'%index),result)
    return result
   require(b'Traceback (most recent call last)' not in data and b'E10 held' not in data,'guest error')
   self.stopping.wait(.08)
  raise TimeoutError('no private response')
 def reattest(self,sub):
  self.live.reattest(sub)
  if self.broker:self.broker.refresh()
 def handle(self,logs,x,report,last,attested):
  ch=self.channel
  if ch.closed:return
  if self.task is not None:
   if not self.task.done():return
   result=self.task.result()
   keep(self.root/('batch-%02d'%ch.position),dict(data=result,spent_ns=time.monotonic_ns()-self.start,finished_ns=time.time_ns()))
   self.a.note('lot',seq=ch.position,arm=result['arm'],lot=result['lot'],docs=len(result['outputs']),reason=result['reason'])
   self.task=None
   self.a.progress()
   if ch.position==len(ch.rows) or ch.refused:
    keep(self.root/'close',ch.close())
    self.broker.close()
    self.broker=None
    return
  if ch.index==0:
   if e10_channel.extract(logs,0) is None:return
   keep(self.root/'ready',ch.ready())
   self.discard()
   self.broker=e10_broker.Service(self.a,self.live,self.w,self.a.session)
   self.broker.refresh()
   self.a.note('recipient-verified',uid=self.record['uid'])
   return
  row=ch.rows[ch.position]
  if report['count']<=self.tip or time.time()-attested>=32 or last['Body']['Expires']-time.time()<8:return
  self.live.observe(x,report,last)
  keep(self.root/('begin-%02d'%(ch.position+1)),dict(utc_ns=time.time_ns(),row=row,tip=report['count'],sha=self.a.sha(self.live.read_tip())))
  self.start=time.monotonic_ns()
  q,reply,box=self.broker.release(row['arm'],row['lot'],ch)
  if row['arm']=='guard':self.tip=report['count']
  self.task=self.executor.submit(ch.deliver,q,reply,box)
 def close(self):
  self.stopping.set()
  try:
   self.executor.shutdown(wait=True)
   if self.broker:self.broker.close()
  finally:
   if self.restore:self.restore()
   self.discard()
