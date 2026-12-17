"""Synthetic check of ranalyze.py: a root with two blocks, one non evaluable try with its retry, and known intervals."""
import csv,json,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
ARMS=('baseline','revision')
CONDS=('poll-500','poll-1000','poll-2000','poll-5000','poll-10000','watch-10000')

def build(root,break_one=True,missing_second=False):
    Y=root/'experiments'/'R'/'R00-TEST'
    N=root/'protocol'/'R00-TEST'
    (Y/'report').mkdir(parents=True);N.mkdir(parents=True)
    shutil.copy(HERE/'ranalyze.py',Y/'report'/'ranalyze.py');shutil.copy(HERE/'rderive.py',Y/'report'/'rderive.py')
    rows=[];k=0
    for block in (1,2):
        for arm in ARMS:
            for c in CONDS:
                k+=1
                kind,ms=c.split('-')
                rows.append(dict(slot='R-%03d'%k,block=block,version=arm,condition=c,mode='enforce',poll_ms=ms if kind=='poll' else '10000',watch='1' if kind=='watch' else '0',report_s=30,grid_ms=500,samples=241,gate='x'))
    with (N/'slots.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
    def put(name,cls,reason,r=None,error=None):
        d=Y/'analysis'/name;d.mkdir(parents=True)
        (d/'classification.json').write_text(json.dumps({'slot':name,'class':cls,'reason':reason,'error':error}))
        if r:(d/'result.json').write_text(json.dumps(r))
    def result(arm,c,lo,hi):
        key='map_end' if arm=='baseline' else 'revoke_end'
        return dict(outcome='denied',stage_via='watch' if c.startswith('watch') else 'poll',post_denied=120,straddling_attempts=1,widths_ns=10_000_000,
                    delays_ms={'observed':[lo,hi],key:[lo,hi+1],'first_denied':[lo+200,hi+250],'last_success':[-50,5]})
    for n,row in enumerate(rows):
        base=100+10*n
        if break_one and row['slot']=='R-004':
            put('R-004','non_evaluable','clock_bound',error='ValueError: no clock bracket')
            put('R-004-r2','evaluable','denied',result(row['version'],row['condition'],base,base+50))
        elif missing_second and row['slot']=='R-010':
            put('R-010','non_evaluable','clock_bound')
        elif missing_second and row['slot']=='R-011':
            pass
        else:
            put(row['slot'],'evaluable','denied',result(row['version'],row['condition'],base+(30 if row['version']=='revision' else 0),base+50+(30 if row['version']=='revision' else 0)))
    return Y

class T(unittest.TestCase):
    def run_it(self,**kw):
        tmp=Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree,tmp,True)
        Y=build(tmp,**kw)
        out=subprocess.run([sys.executable,'-B',str(Y/'report'/'ranalyze.py'),str(tmp/'out')],capture_output=True,text=True)
        self.assertEqual(out.returncode,0,out.stderr)
        return tmp/'out',json.loads((tmp/'out'/'results.json').read_text())
    def test_complete_with_retry(self):
        out,res=self.run_it()
        t=res['totals']
        self.assertEqual((t['planned'],t['started'],t['evaluable'],t['tries'],t['non_evaluable_tries'],t['anomaly']),(24,24,24,25,1,0))
        self.assertEqual(t['reasons'],{'clock_bound':1})
        with (out/'slots.csv').open() as f:rows=list(csv.DictReader(f))
        self.assertEqual(len(rows),25)
        self.assertEqual(sum(int(r['final']) for r in rows),24)
        self.assertEqual([r['final'] for r in rows if r['slot']=='R-004'],['0'])
        self.assertEqual([r['final'] for r in rows if r['slot']=='R-004-r2'],['1'])
        cond={(c['version'],c['condition']):c for c in res['conditions']}
        self.assertEqual(cond[('baseline','poll-500')]['evaluable'],2)
        # every (arm, condition) has two evaluable positions; the retried one is the baseline poll-2000 position of block 1... check its tries
        self.assertEqual(sum(c['tries'] for c in res['conditions']),25)
        self.assertEqual(sum(c['non_evaluable_tries'] for c in res['conditions']),1)
    def test_pairs_and_disjoint(self):
        out,res=self.run_it(break_one=False)
        pairs={(c['condition'],c['indicator']):c for c in res['contrasts']}
        p=pairs[('poll-500','observed')]
        self.assertEqual(p['pairs'],2)
        self.assertEqual(p['diff_median_ms'],90)      # 6 positions apart (10 ms each) plus the 30 ms the synthetic revision adds
        self.assertEqual((p['diff_min_ms'],p['diff_max_ms']),(90,90))
        self.assertEqual((p['disjoint_pairs'],p['revision_later_pairs']),(2,2))
        self.assertNotIn('ci95',p)       # descriptive only: no interval is computed
        with (out/'pairs.csv').open() as f:rows=[r for r in csv.DictReader(f) if r['condition']=='poll-500' and r['indicator']=='observed']
        self.assertEqual([(r['block'],r['relation']) for r in rows],[('1','revision_later'),('2','revision_later')])
        self.assertTrue(res['descriptive_only'])
    def test_later_blocks_are_out_of_scope(self):
        tmp=Path(tempfile.mkdtemp());self.addCleanup(shutil.rmtree,tmp,True)
        Y=build(tmp,break_one=False)
        # a fifth block exists in the roster and one slot of it has data: it must not enter any total
        N=tmp/'protocol'/'R00-TEST'
        rows=list(csv.DictReader((N/'slots.csv').open()))
        extra=dict(rows[0],slot='R-049',block=5)
        with (N/'slots.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows+[extra])
        d=Y/'analysis'/'R-049';d.mkdir(parents=True)
        (d/'classification.json').write_text(json.dumps({'slot':'R-049','class':'evaluable','reason':'denied','error':None}))
        out=subprocess.run([sys.executable,'-B',str(Y/'report'/'ranalyze.py'),str(tmp/'out')],capture_output=True,text=True)
        self.assertEqual(out.returncode,0,out.stderr)
        res=json.loads((tmp/'out'/'results.json').read_text())
        self.assertEqual((res['totals']['planned'],res['totals']['evaluable'],res['totals']['tries']),(24,24,24))
        self.assertEqual(res['out_of_scope'],['R-049'])
    def test_positions_not_started_are_counted_planned(self):
        out,res=self.run_it(missing_second=True)
        t=res['totals']
        self.assertEqual(t['planned'],24)
        self.assertEqual(t['started'],23)          # R-011 has no try at all
        self.assertEqual(t['evaluable'],22)        # R-004 retried OK; R-010 non evaluable with no retry yet and R-011 not started are not evaluable
        self.assertEqual(t['non_evaluable_tries'],2)
    def test_percentiles(self):
        sys.path.insert(0,str(HERE))
        import ranalyze
        self.assertEqual(ranalyze.pct([1,2,3,4,5,6,7,8,9,10],95),10)
        self.assertEqual(ranalyze.pct([1,2,3,4,5,6,7,8,9,10],50),5)
        self.assertEqual(ranalyze.summary([3,1,2])['median'],2)


class D(unittest.TestCase):
    OFFSET=5_000_000_000
    def archive(self,revoked=True):
        import rderive
        d=Path(tempfile.mkdtemp());self.addCleanup(shutil.rmtree,d,True)
        begin,end=10_000_000_000,10_050_000_000
        (d/'revoke.json').write_text(json.dumps(dict(request_begin=begin,request_end=end)))
        with (d/'anchors.jsonl').open('w') as f:
            for i in range(0,200):
                p=9_000_000_000+i*25_000_000
                f.write(json.dumps(dict(status='observed',sample=i,t1=dict(realtime_ns=0,monotonic_ns=p),t2=dict(realtime_ns=0,monotonic_ns=p+500_000-self.OFFSET),
                    t3=dict(realtime_ns=0,monotonic_ns=p+500_000-self.OFFSET),t4=dict(realtime_ns=0,monotonic_ns=p+1_000_000)))+'\n')
        def ev(seq,state,revokedAt=None):
            return dict(type='MODIFIED',object=dict(metadata=dict(resourceVersion='rv%d'%seq),status=dict(evidenceSequence=seq,authorizationState=state,revokedAt=revokedAt,signature=dict(signature='x'))))
        rows=[dict(type='BOOKMARK',object=dict(metadata=dict(resourceVersion='b'))),ev(1,'authorized'),ev(2,'authorized')]
        if revoked:rows+=[ev(4,'revoked','2026-12-17T09:47:23Z'),ev(3,'revoked','2026-12-17T09:47:23Z')]
        (d/'evidence.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        self.ack=10_500_000_000;self.signed=10_499_000_000
        (d/'agent.log').write_text('time=x level=INFO msg="R publication" policy=p uid=u seq=3 digest=d rv=1 sign_from_ns=1 sign_to_ns=%d send_ns=2 ack_ns=%d ok=true\n'%(self.signed-self.OFFSET,self.ack-self.OFFSET)+
            'time=x level=INFO msg="R publication" policy=p uid=u seq=4 digest=d rv=1 sign_from_ns=1 sign_to_ns=1 send_ns=2 ack_ns=1 ok=true\n')
        (d/'verdicts.jsonl').write_text(''.join(json.dumps(v)+'\n' for v in [
            dict(label='later',rv='rv1',begin_mono=10_100_000_000,end_mono=10_110_000_000,verdict=dict(valid=False,authorized_and_compliant=False)),
            dict(label='before',rv='rv3',begin_mono=1,end_mono=2,verdict=dict(valid=True,authorized_and_compliant=True)),
            dict(label='later',rv='rv3',begin_mono=10_700_000_000,end_mono=10_760_000_000,verdict=dict(valid=True,authorized_and_compliant=False))]))
        return d,begin,end,rderive
    def test_first_revoked_is_lowest_sequence_and_bracketed(self):
        d,begin,end,rderive=self.archive()
        s=rderive.stages(d)
        self.assertEqual(s['seq'],3)
        lo,hi=s['published']
        self.assertLessEqual(lo,(self.ack-end)/1e6);self.assertGreaterEqual(hi,(self.ack-begin)/1e6)
        self.assertLess(hi-lo,80.0)       # the request width (50 ms) plus the bracket (one 25 ms anchor spacing and the 1 ms exchange)
        slo,shi=s['signed']
        self.assertLessEqual(slo,lo)
        self.assertEqual(s['verified'],[round((10_700_000_000-end)/1e6,3),round((10_760_000_000-begin)/1e6,3)])
        self.assertEqual((s['verdict_valid'],s['verdict_authorized_and_compliant']),(True,False))
    def test_no_revoked_report_is_an_absence(self):
        d,begin,end,rderive=self.archive(revoked=False)
        s=rderive.stages(d)
        self.assertEqual(s,dict(seq=None,revoked_at=None))

if __name__=='__main__':unittest.main()
