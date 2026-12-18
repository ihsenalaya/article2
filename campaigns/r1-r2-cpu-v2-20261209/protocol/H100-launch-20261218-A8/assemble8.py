"""Build the A8 launch variant from the immutable A7 public tree. Never allocate."""
import ast
import hashlib
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
A7=HERE.parent/'H100-launch-20261218-A7'
sys.path.insert(0,str(A7))
import assemble7
from assemble import once
from guard6 import need

def build(out):
    assemble7.build(out)
    for f in sorted(out.iterdir()):
        if not f.is_file() or f.suffix not in ('.py','.txt','.sh'):continue
        text=f.read_text().replace('/act7','/act8').replace('rg-a7-','rg-a8-')
        text=text.replace('handler7.py','handler8.py').replace('entry_state7.py','entry_state8.py')
        if f.name=='admit6.py':
            text=once(text,'import guard6 as g','import guard6 as g\nimport retirement, fence')
            text=once(text,"   note('sentinel',engine=engine,labels=actual['labels'])","""   note('sentinel',engine=engine,labels=actual['labels'])
   fence.mark(w,epoch,report['count'],min(last['Body']['Expires'],hard,attested+50),
              sh,kub,collector.drainer,ctrl/'bin/verify-evidence',saveb)
   note('result-fenced',engine=engine,seq=local(w/'result-boundary.json')['sequence'])""")
            # Detect late publications after the map retirement checks.
            text=once(text," g.close_reports(rows)"," retirement.verify_files(w,rows)")
            text=once(text," final=local(w/'tail')['items']",""" raw=kub('-n aiops-system get runtimeplacementevidences -o json')
 saveb(w/'settled-tail',raw)
 final=json.loads(raw)['items']""")
            text=once(text,"\n verify_tail(w,tip)","""
 n=tip['status']['evidenceSequence']
 area=w/'archive'/uid
 get=collector.guest_reader(sh)
 for seq in range(1,n+1):
  for stage in ('prepared','published'):
   leaf=area/('%020d.%s.json'%(seq,stage))
   if not leaf.exists():reports.persist(leaf,get(uid+'/'+leaf.name))
 collector.all_published(w,sh,uid,n)
 verify_tail(w,tip)""")
            # Early listing can race a publication. Keep the early files, check the exact inventory after cleanup.
            text=once(text,"   collector.all_published(w,sh,r['uid'],n)","   saveb(w/'pre-retirement-count',n)")
        if f.name=='linux_sequence.py':
            text=once(text,'        a=self.admission\n        need(a.local','        import retirement\n        a=self.admission\n        need(a.local')
            text=once(text,"            a.g.close_reports(a.local(w/'end-to-end'))",
                            "            retirement.verify_files(w,a.local(w/'end-to-end'))")
        if f.suffix=='.py':ast.parse(text)
        if f.name in ('handler7.py','entry_state7.py'):
            f=f.rename(f.with_name(f.name.replace('7.py','8.py')))
        f.write_bytes(text.encode())
    for name in ('fence.py','retirement.py'):
        (out/name).write_bytes((HERE/name).read_bytes())
    for f in out.iterdir():
        if f.is_file() and f.suffix in ('.py','.sh','.txt'):
            need(not any(k in f.read_text() for k in ('/act7','handler7.py','entry_state7.py','rg-a7-')),'stale session path')
    need('rg-a8-restore' in (out/'session.sh').read_text() and
         'rg-a8-restore' in (out/'manage.py').read_text(),'restoration mismatch')
    return {f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest()
            for f in out.rglob('*') if f.is_file()}

if __name__=="__main__":
    print(len(build(Path(sys.argv[1]))),"public A8 inputs built")
