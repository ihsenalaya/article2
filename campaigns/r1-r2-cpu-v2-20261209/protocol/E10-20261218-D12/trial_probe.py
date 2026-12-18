"""Observation-only delta for formal trials. Never relax the two mandatory pilot controls."""
import json
def read(f):return json.loads(f.read_bytes())
def need(x,reason):
 if not x:raise ValueError(reason)
def instrument(source):
 def change(x,y):
  nonlocal source
  need(source.count(x)==1,'source drift')
  source=source.replace(x,y)
 change(" require(matched,'unexpected effect')",""" saveb(w/'observed-open',dict(matched=matched,errno=r['errno'],attributed=events[0][5]))""")
 change(" key='deviceAccessAllowed' if arm=='grant' else 'deviceAccessDenied'"," keys=('deviceAccessAllowed','deviceAccessDenied')")
 change("  if status.get('behavior',{}).get(key,0)>first.get('behavior',{}).get(key,0):break","  if any(status.get('behavior',{}).get(key,0)>first.get('behavior',{}).get(key,0) for key in keys):break")
 change("""   and status['conformance']==('conform' if arm=='grant' else 'violation')
   and verdict['authorized_and_compliant']==(arm=='grant'),'unexpected T')""","""   and status['conformance'] in ('conform','violation')
   and type(verdict['authorized_and_compliant']) is bool,'incomplete T')""")
 return source
def review(w,arm):
 r=read(w/'result.json')
 o=read(w/'observation')
 event,=read(w/'events')
 stamp,leaf,pid,tid,mode,decision=event
 need(leaf==int(o['Cgroup']) and pid==tid==o['PID'] and r['begin']<=stamp<=r['end'] and mode==1 and decision in (0,1),'unattributed open')
 positive=r['fd']>=0 and r['errno']==0
 negative=r['fd']==-1 and r['errno']==1
 need(positive or negative,'technical error or missing open')
 pre=read(w/'with-T')['T']['status'];post=read(w/'post-T.json')['status']
 ident=('cgroupID','podUID','monitorEpoch','policyGeneration','policyHash','decisionHash','trustBinding')
 need(all(pre[k]==post[k] for k in ident) and pre['podUID']==o['UID'] and int(pre['cgroupID'])==leaf,'different subject')
 deltas=tuple(post.get('behavior',{}).get(k,0)-pre.get('behavior',{}).get(k,0) for k in ('deviceAccessAllowed','deviceAccessDenied'))
 need(deltas in ((1,0),(0,1)),'ambiguous or missing counter')
 verdict=read(w/'post-T-verdict')
 need(verdict['valid'] is True and type(verdict['authorized_and_compliant'])is bool and post['conformance'] in ('conform','violation'),'invalid report')
 expected=(arm=='grant')
 matched=(positive==expected and decision==int(not expected) and deltas==(int(expected),int(not expected)) and verdict['authorized_and_compliant']==expected and post['conformance']==('conform' if expected else 'violation'))
 return dict(matched_expected_effect=matched,opened=positive,eperm=negative,decision=decision,increments=deltas)
