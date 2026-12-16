"""In-memory design stress test and disposable on-disk schema. Zero measured rows."""
from test_more import Path,unittest,os,sys,json,tempfile,csv,auditor,Q,R
from publication import export
import hashlib,shutil
class Fake:
    def stage_closed(self,slot):return '1'*40
    def push(self,sha):pass
    def read_back(self):return '1'*40
    def integrity(self,sha):return True

def put(p,x):p.write_text(json.dumps(x))
def lines(p,records):p.write_text(''.join(json.dumps(x)+'\n' for x in records))
def csvfile(p,items):
    with p.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=items[0],lineterminator='\n')
        w.writeheader();w.writerows(items)
def simroot(root):
    root.mkdir()
    tables=root/'tables';tables.mkdir()
    for item in (auditor.HERE/'checks/generated.json',):
        frozen=json.loads(item.read_text())
    for f in frozen:(root/f).write_text('SCHEMA-SIMULATION')
    (root/'freeze.sha256').write_text(''.join(auditor.sha(root/f)+'  '+f+'\n' for f in frozen))
    put(root/'qualified.json',dict(id=root.name,pilots=4,simulation=True))
    points=[];events=[]
    for slot in auditor.plan():
        key=slot['slot']
        a=root/'analysis'/key;d=root/'records'/key
        for p in (a,d):p.mkdir(parents=True)
        t='SIM-'+key
        m=dict(slot,series=root.name,trial=t,name=t,reference='simulation')
        put(d/'slot.json',m)
        put(d/'initial.json',dict(uid=t))
        for label in ('before','after','after-stable'):
            put(d/(label+'.json'),dict(data=dict(exec_rules=[],net_rules=[],file_rules=[])))
        for label in ('before','after'):put(d/('agent-'+label+'.json'),dict(restarts=0))
        user=[];server=[];stream=[]
        for i in range(500):
            for port in (32181,32182):
                k=f'{t}/{i:04d}/{port}'
                ns=(i+1)*20000000
                blocked=port==32181 and i>0
                tid=port-32180
                user.append(dict(id=k,due_ns=ns,begin_ns=ns,return_ns=ns+9000,tid_ns=tid,port=port,connect_errno=int(blocked)))
                if not blocked:server.append(dict(marker=k,port=port,mono=ns+8000))
                stream.append(dict(marker=k,port=port,host_tid=tid,host_pid=1,namespace_tid=tid,leaf=1,kernel_ns=ns+1000,
                    user_ns=ns,user_return_ns=ns+9000,kernel_exit_ns=ns+7000,hook_ns=ns+3000,
                    verdict='deny' if blocked else 'allow',errno=int(blocked),due_ns=ns,
                    pilot_low=ns,pilot_high=ns+5000,width_ns=5000,pilot_receipt_ns='' if blocked else ns+8000,
                    phase='post' if i else 'pre',result='kernel_denial' if blocked else ('pre_effect' if port==32181 else 'received')))
        lines(d/'probe.jsonl',user);lines(d/'receiver.jsonl',server)
        csvfile(a/'calls.csv',stream)
        csvfile(a/'timeline.csv',[dict(stage='activate_lo',worker_ns=30000000),dict(stage='activate_hi',worker_ns=30000200)])
        r=dict(slot=key,condition=m['condition'],trial=t,uid=t,container=t,decision=t,policy=t,report=t,valid=True,
                authorized_and_compliant=False,verified_cleanup=True,calls=1000,pid=1,leaf=1,classification='effect',pre_receipts=1,post_receipts=0)
        put(a/'result.json',r)
        points.append(dict(**r,group=('Derivative' if m['version']=='baseline' else 'Revision')+' '+m['condition']))
        (d/'original.sha256').write_text('SIMULATION')
        digest=''.join(auditor.sha(f)+'  '+f.name+'\n' for f in sorted(d.iterdir()))
        (d/'SHA256SUMS').write_text(digest)
        for e in ('reserved','sealed','verified'):
            events.append(dict(m,event=e,utc='2026-01-01T00:00:00+00:00',digest=auditor.sha(d/'original.sha256'),summary=auditor.sha(a/'result.json')))
    lines(root/'ledger.jsonl',events)
    csvfile(tables/'points.csv',points)
    csvfile(tables/'summary.csv',[dict(group=g,planned=30,observed=30,evaluable=30,held=0,inconclusive=0,effects=30,pre_receipts=30,post_receipts=0)
        for g in sorted({p['group'] for p in points})])
    return tables
class Schema(unittest.TestCase):
    def test_ephemeral_all_adverse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/auditor.HERE.name
            t=simroot(root)
            self.assertEqual(auditor.reconcile(root,t),120000)
            for path,what in [(root/'records/SR3-001/probe.jsonl','hash'),(root/'analysis/SR3-001/result.json','summary'),(t/'points.csv','points')]:
                saved=path.read_bytes()
                path.write_bytes(b'changed\n')
                with self.assertRaises((ValueError,KeyError)):auditor.reconcile(root,t)
                path.write_bytes(saved)
            (root/'HOLD.json').write_text('{}')
            with self.assertRaisesRegex(ValueError,'hold'):auditor.reconcile(root,t)
    def test_publisher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'latest').write_text('10')
            transport=Fake()
            for now in [20,30]:export(root,transport,lambda:now,slot='sim',closed=True)
            transport.read_back=lambda:'0'*40
            with self.assertRaises(ValueError):export(root,transport,lambda:40,slot='sim',closed=True,incident=True)
            self.assertEqual((root/'latest').read_text(),'30')
            with self.assertRaises(ValueError):export(root,Fake(),lambda:3630,slot='sim',closed=True)
    def test_no_old_closure(self):
        for d in [Q,R]:
            with self.assertRaises(ValueError):auditor.reconcile(d,d/'analysis')
class Safety(unittest.TestCase):
    def test_scoped_schedule(self):
        from qualification import dedicated
        from stimulus import contend,window
        for mode in ('retry','disappearance'):
            pod,_=dedicated(mode,json.loads((R/'images.json').read_text()))
            clock=[0.0]
            sent=[]
            def wait(n):clock[0]+=n
            def observe():return dict(uid='U',retired=False,parent_annotation_conflict=len(sent)==3)
            def patch(payload):
                self.assertEqual(payload['metadata']['uid'],'U')
                self.assertEqual(list(payload['metadata']['annotations']),['qualification.runtimeguard.local/tick'])
                sent.append(clock[0])
            self.assertEqual(contend(pod,mode,'U',0,observe,patch,lambda:clock[0],wait),3)
            self.assertGreaterEqual(sent[0],window(pod,mode)[0])
            pod['metadata']['name']='rgs-sr3-001-12345678'
            with self.assertRaises(ValueError):window(pod,mode)
    def test_loss(self):
        from linkage import join,witness
        from unittest.mock import patch
        import linkage
        d=R/'challenges/disappearance'
        original=linkage.get
        def damaged(p):
            x=original(p)
            if p.name=='trace-end.json':x['stats'][0]=x['stats'][0].replace('overrun: 0','overrun: 1')
            return x
        with patch.object(linkage,'get',damaged),self.assertRaisesRegex(ValueError,'trace loss'):
            list(join(d,*witness(d)))
