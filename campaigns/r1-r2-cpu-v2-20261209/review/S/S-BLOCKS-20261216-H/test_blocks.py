"""Public regression. All fabricated fixtures stay in memory or a temporary child directory."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from copy import deepcopy
import json
import prerequisites

from check import (BASE,HISTORY,INTERRUPTED,C,EXPERIMENTS,CELLS,PRIORITY,REFERENCES,Registry,assert_release,boundary,
                   clock,completed,controls,data,inspect,ledger,load_plan,rows,segment_name,sha,signature_reader,
                   table,verify_hashes)
from evidence import Anchors,activation_phase,syscalls,unique_matching
from paired import cells,contrasts,export,paired

PLAN=load_plan()
STAMP='2026-12-16T23:59:59Z'
TOKEN='ca'*32


def events(n=8):
    out=[]
    for row in PLAN[:n]:
        trial=row['slot']
        shared=dict(slot=trial,trial=trial,series=BASE,version=row['version'],condition=row['condition'],
                    name='synthetic-'+trial,reference=REFERENCES[row['version']])
        for kind in ('reserved','sealed','verified'):
            out.append(dict(utc=STAMP,event=kind,**shared))
    return out


def fake(rows,series=BASE,boot='simulated-a'):
    for row in rows:
        slot=row['slot']
        adverse=int(row['version']=='revision')
        yield dict(series=series,boot=boot,slot=slot,version=row['version'],condition=row['condition'],
                   **{k:'synthetic-'+k+slot for k in PRIORITY},report='simulated-'+slot,
                   valid=True,authorized_and_compliant=False,verified_cleanup=True,calls=1000,
                   classification='effect' if adverse else 'no_observed_effect',pre=adverse,post=0,
                   witness=500,witness_denied=0,denied=500-adverse,missing=0,discordant=adverse,
                   forbidden_discordant=adverse,max_local_ns=1,max_width_ns=2,
                   activation_width_ns=0,exec_minus_activation_ns=-1)


def initial(n=4,closed=True):
    r=Registry()
    r.exclude_predecessor()
    r.append(PLAN,r.descriptor(),list(fake(PLAN[:n])),'simulated-a','initial',TOKEN,closed)
    return r


class Matrix(unittest.TestCase):
    def test_protocol(self):
        p=C/'protocol'/BASE
        x=EXPERIMENTS/BASE
        self.assertEqual(len(PLAN),120)
        self.assertIn('segment.json',verify_hashes(p))
        self.assertEqual(data(p/'segment.json'),Registry().descriptor())
        self.assertEqual(data(p/'segment.json'),data(x/'segment.json'))
        for path,h in data(p/'checks/generated.json').items():
            self.assertEqual(h,sha(x/path))

    def test_separate_qualification_attempt(self):
        first='S00-R4-20261216'
        self.assertEqual(BASE,first+'-H')
        for old in (first,INTERRUPTED,first+'-C',first+'-D',first+'-E',first+'-F',first+'-G'):
            self.assertEqual(sha(C/'protocol'/old/'slots.csv'),sha(C/'protocol'/BASE/'slots.csv'))
            self.assertEqual(data(C/'protocol'/old/'manifest.json')['design']['seed'],
                             data(C/'protocol'/BASE/'manifest.json')['design']['seed'])
            with self.assertRaises(ValueError):Registry().read(PLAN,EXPERIMENTS/old)
            e=events(4)
            for z in e:z['series']=old
            with self.assertRaises(ValueError):ledger(e,PLAN,BASE,1)
            r=Registry()
            with self.assertRaises(ValueError):
                r.append(PLAN,r.descriptor(),list(fake(PLAN[:4],series=old)),'simulated-a','initial',TOKEN,False)

    def test_uncreated_B_pilot_excluded(self):
        old=EXPERIMENTS/INTERRUPTED
        pilot,=rows(old/'pilots.jsonl')
        self.assertFalse(data(old/'calibration'/'pilot-01'/'complete.json')['ok'])
        self.assertFalse((old/'calibration'/'pilot-01'/'initial.json').exists())
        self.assertFalse((old/'ledger.jsonl').exists())
        r=Registry()
        r.exclude_predecessor()
        self.assertFalse(r.items)
        obs=list(fake(PLAN[:4]))
        obs[0]['trial']=pilot['trial']
        with self.assertRaises(ValueError):
            r.append(PLAN,r.descriptor(),obs,'simulated-a','initial',TOKEN,False)

    def test_two_boot_matrix(self):
        r=initial(44)
        self.assertEqual(r.descriptor(),dict(series=BASE+'-B02',sequence=2,first_block=12,last_block=30,
                                             previous_series=BASE,previous_ledger_sha256=TOKEN))
        r.append(PLAN,r.descriptor(),list(fake(PLAN[44:],BASE+'-B02','simulated-b')),
                 'simulated-b','secondary','d3'*32,False)
        completed(r)
        self.assertEqual(r.items[44]['slot'],'SR4-045')
        self.assertEqual(sum(v['calls'] for v in r.items),120000)
        with self.assertRaises(ValueError):r.descriptor()
        with TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            out=Path(tmp)/'synthetic'
            export(out,r,True)
            self.assertEqual(data(out/'summary.json')['historical_included'],0)
            self.assertEqual(len(table(out/'cells.csv')),12)
            self.assertTrue({'effects.svg','effects.pdf'}<=verify_hashes(out,complete=True))
            self.assertTrue((out/'effects.pdf').read_bytes().startswith(b'%PDF'))
            self.assertIn(b'<svg',(out/'effects.svg').read_bytes())
            self.assertEqual(len(table(out/'blocks.csv')),30)
            self.assertEqual(len(table(out/'evidence.csv')),120)
            self.assertEqual(float(table(out/'paired.csv')[0]['paired_risk_difference']),1)

    def test_every_whole_block_boundary(self):
        for size in range(4,120,4):
            with self.subTest(starts=size):
                r=initial(size)
                self.assertEqual(r.descriptor()['first_block'],1+size//4)
                self.assertEqual(len(ledger(events(size),PLAN,BASE,1)),size)
                with self.assertRaises(ValueError):completed(r)

    def test_three_segments(self):
        r=initial(4)
        for k in (2,3):
            boot=f'simulated-{k}'
            name=segment_name(k)
            r.append(PLAN,r.descriptor(),list(fake(PLAN[(k-1)*4:k*4],name,boot)),boot,name,str(k)*64,True)
        self.assertEqual(r.descriptor()['first_block'],4)
        self.assertEqual(r.descriptor()['previous_series'],BASE+'-B03')

    def test_partial_reservation_and_block(self):
        for cut in range(1,12):
            with self.subTest(cut=cut),self.assertRaises(ValueError):ledger(events()[:-cut],PLAN,BASE,1)
        for n in (1,2,3,5,6,7,119):
            with self.subTest(n=n),self.assertRaises(ValueError):initial(n)

    def test_repeated_swapped_held_or_foreign_slot(self):
        for key,value in [('trial','SR4-001'),('slot','SR4-001'),('slot','SR3-002'),('series',HISTORY),
                          ('event','held'),('utc','2026-12-16T22:00:00Z')]:
            e=events()
            for item in e[3:5]:item[key]=value
            with self.subTest(key=key,v=value),self.assertRaises(ValueError):ledger(e,PLAN,BASE,1)
        e=events()
        with self.assertRaises(ValueError):ledger(e[12:]+e[:12],PLAN,BASE,1)

    def test_ledger_digest_and_boundary(self):
        stop=dict(series=BASE,last_verified_slot='SR4-004',last_verified_block=1,reason='test',
                  ledger_sha256=TOKEN,utc='2026-12-17T00:00:00Z')
        boundary(stop,BASE,1,TOKEN,STAMP)
        for k,v in [('ledger_sha256','1'*64),('series',HISTORY),('last_verified_slot','SR4-003'),
                    ('last_verified_block',2),('reason',''),('utc','2026-12-15T00:00:00Z')]:
            with self.subTest(key=k),self.assertRaises(ValueError):
                boundary(dict(stop,**{k:v}),BASE,1,TOKEN,STAMP)

    def test_no_restart_without_stop(self):
        r=initial(closed=False)
        with self.assertRaises(ValueError):r.descriptor()

    def test_reused_boot_reservation_digest_or_gap(self):
        for key,value in [('previous_ledger_sha256','b'*64),('first_block',3),('series',BASE+'-B03'),
                          ('boot','simulated-a'),('lease','initial')]:
            r=initial()
            desc=r.descriptor()
            boot=value if key=='boot' else 'simulated-b'
            lease=value if key=='lease' else 'next'
            if key in desc:desc[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                r.append(PLAN,desc,list(fake(PLAN[4:8],BASE+'-B02',boot)),boot,lease,'2'*64,False)

    def test_block_collision_or_invalid_observation(self):
        obs=list(fake(PLAN[:4]))
        for key,value in ([(k,obs[0][k]) for k in (*PRIORITY,'report','slot')]+
                          [('boot','other'),('series',HISTORY),('slot','SR3-002'),('valid',False),
                           ('verified_cleanup',False),('witness',0),('calls',999),('classification','inconclusive')]):
            copy=list(fake(PLAN[:4]))
            copy[1][key]=value
            r=Registry()
            with self.subTest(key=key),self.assertRaises(ValueError):
                r.append(PLAN,r.descriptor(),copy,'simulated-a','initial',TOKEN,False)

    def test_prior_identity_relabelled(self):
        prior=table(C/'review/S'/HISTORY/'tables/evidence.csv')[0]
        for key in (*PRIORITY,'boot'):
            r=Registry()
            r.exclude_predecessor()
            boot=prior[key] if key=='boot' else 'simulated-a'
            obs=list(fake(PLAN[:4],boot=boot))
            obs[1][key]=prior[key]
            with self.subTest(key=key),self.assertRaises(ValueError):
                r.append(PLAN,r.descriptor(),obs,boot,'initial',TOKEN,False)
        with self.assertRaises(ValueError):r.read(PLAN,EXPERIMENTS/HISTORY)

    def test_retains_unfavourable_observations(self):
        r=initial(120,False)
        completed(r)
        arms=list(cells('test',r.items))
        self.assertEqual([a['pre_positive'] for a in arms],[0,0,30,30])
        self.assertFalse(any(a['authorized_and_compliant'] for a in arms))
        effects=list(paired('test',list(contrasts(r.items)),100))
        self.assertEqual([a['paired_risk_difference'] for a in effects],[1,1,0,0])
        self.assertEqual(effects[0]['mc_nemar_exact_two_sided'],2/2**30)
        self.assertTrue(all(a['degenerate_interval'] for a in effects))
        r.items[2]['boot']='other'
        with self.assertRaises(ValueError):completed(r)
        with self.assertRaises(ValueError):list(contrasts(r.items))

    def test_stratified_resampling(self):
        r=initial(8)
        r.append(PLAN,r.descriptor(),list(fake(PLAN[8:12],BASE+'-B02','simulated-b')),
                 'simulated-b','secondary','d3'*32,False)
        for item in r.items[8:]:item['pre']=int(item['pre']==0)
        obs=list(contrasts(r.items))
        e=list(paired('stratified',obs,100))[0]
        self.assertEqual(e['paired_risk_difference'],1/3)
        self.assertEqual((e['bootstrap_low'],e['bootstrap_high']),(1/3,1/3))
        self.assertEqual(e['singleton_strata'],1)
        self.assertIsNone(list(paired('single',obs[-1:],100))[0]['bootstrap_low'])


def blank(item):
    item.update(classification='non_evaluable',valid=False,authorized_and_compliant=False,
                **dict.fromkeys(('pre','post','witness','witness_denied','denied','missing','discordant','forbidden_discordant',
                                 'max_local_ns','max_width_ns','activation_width_ns','exec_minus_activation_ns')))


class NonEvaluable(unittest.TestCase):
    """A Pod whose signed reports all fail the external signature check is kept, counted and never read as an outcome."""
    def matrix(self,*slots):
        r=initial(120,False)
        for item in r.items:
            if item['slot'] in slots:blank(item)
        return r

    def test_counted_kept_and_excluded_from_rates(self):
        base=[z for z in initial(120,False).items if (z['version'],z['condition'])==('baseline','S2')][0]['slot']
        r=self.matrix(base)
        completed(r)
        self.assertEqual(sum(z['calls'] for z in r.items),120000)
        arms={(a['version'],a['condition']):a for a in cells('test',r.items)}
        self.assertEqual((arms['baseline','S2']['pods'],arms['baseline','S2']['evaluable'],arms['baseline','S2']['non_evaluable']),(30,29,1))
        self.assertEqual((arms['revision','S2']['pods'],arms['revision','S2']['evaluable'],arms['revision','S2']['non_evaluable']),(30,30,0))
        self.assertEqual(arms['baseline','S2']['calls'],30000)
        self.assertEqual(arms['baseline','S2']['pre']+arms['baseline','S2']['denied'],29*500)
        effects={a['contrast']:a for a in paired('test',list(contrasts(r.items)),100)}
        self.assertEqual((effects['revision_minus_baseline_S2']['blocks'],effects['revision_minus_baseline_S2']['blocks_total']),(29,30))
        self.assertEqual((effects['S2_minus_S1_baseline']['blocks'],effects['revision_minus_baseline_S1']['blocks']),(29,30))
        self.assertEqual(effects['revision_minus_baseline_S1']['paired_risk_difference'],1)

    def test_every_other_check_still_applies(self):
        r2=initial(4,False)
        item=list(fake(PLAN[4:8]))[0]
        blank(item);item['pre']=0
        with self.assertRaises(ValueError):
            r2.append(PLAN,r2.descriptor(),[item]+list(fake(PLAN[5:8])),'simulated-b','second',TOKEN[::-1],False)
        item=list(fake(PLAN[4:8]))[0]
        blank(item);item['verified_cleanup']=False
        r3=initial(4,False)
        with self.assertRaises(ValueError):
            r3.append(PLAN,r3.descriptor(),[item]+list(fake(PLAN[5:8])),'simulated-b','third',TOKEN[::-1],False)

    def test_systematic_non_evaluable_pods_stop_the_series(self):
        r=initial(120,False)
        for item in r.items[:9]:blank(item)
        with self.assertRaises(ValueError):completed(r)

    def test_archived_trial_is_read_again_independently(self):
        import shutil,evidence
        source=EXPERIMENTS/'S00-R4-20261216-E'
        raw=source/'records/SR4-051'
        facts=source/'held-facts/SR4-051'
        with TemporaryDirectory() as tmp:
            tmp=Path(tmp);d=tmp/'records/SR4-051';o=tmp/'analysis/SR4-051'
            shutil.copytree(raw,d);shutil.copytree(facts,o)
            after=json.loads((d/'before.json').read_text())
            after['start']+=10**10;after['end']+=10**10
            for name in ('after','after-stable'):(d/(name+'.json')).write_text(json.dumps(after))
            shutil.copy(d/'agent-before.json',d/'agent-after.json')
            (d/'retired.json').write_text(json.dumps(dict(pod_tree_absent=True)))
            slot=json.loads((d/'slot.json').read_text());setup=json.loads((d/'setup.json').read_text())
            policy=json.loads((d/'P-before.json').read_text())['spec']['derivation']
            status=json.loads((d/'status.json').read_text())
            verdicts=[json.loads(l) for l in (d/'verdicts.jsonl').read_text().splitlines()]
            r=dict(slot='SR4-051',trial=slot['trial'],condition=slot['condition'],uid=json.loads((d/'initial.json').read_text())['uid'],
                   boot=setup['worker_boot'],container=status['containerStatuses'][0]['containerID'].split('//')[1],
                   decision=policy['decisionHash'],policy=policy['policyHash'],generation=2,report=verdicts[-1]['rv'],
                   valid=False,authorized_and_compliant=False,authorized_control=None,verified_cleanup=True,verifier=True,calls=1000,
                   unresolved_calls=None,missing_post=None,before=0,after=0,classification='non_evaluable',
                   non_evaluable=dict(appraised=len(verdicts)))
            m=json.loads((d/'slot.json').read_text())
            keys=json.loads((source/'keys.json').read_text())
            def run(**change):
                return evidence.non_evaluable(source,None,dict(m,reference=slot['reference']),dict(r,**change),d,o,setup['worker_boot'],
                                              evidence.signature_reader(),False)
            seen=run()
            self.assertEqual((seen['classification'],seen['pre'],seen['leaf'],seen['calls']),('non_evaluable',None,None,1000))
            with self.assertRaises(ValueError):run(report='1')
            with self.assertRaises(ValueError):run(unresolved_calls=0)
            (d/'T-active.json').write_text('{}')
            with self.assertRaises(ValueError):run()
            (d/'T-active.json').unlink()
            # A report that does verify makes the claim false.
            reports=[json.loads(l) for l in (d/'evidence.jsonl').read_text().splitlines()]
            good=[x for x in reports if x.get('object') and x['object'].get('status',{}).get('evidenceSequence')==2][0]['object']
            self.assertTrue(evidence.signature_reader()(good,(d/'public.hex').read_text().strip()))


class Prerequisites(unittest.TestCase):
    def example(self,launcher,old=None):
        d=old or (EXPERIMENTS/INTERRUPTED/'challenges'/('retry' if launcher else 'disappearance'))
        initial=data(d/'initial.json')
        fixture=data(d/'fixture.json')
        objects=dict(serviceaccount=dict(name='default',uid='synthetic-sa-'+initial['name'],resourceVersion='21'))
        if launcher:objects['configmap']=dict(name='kube-root-ca.crt',uid='synthetic-map-'+initial['name'],resourceVersion='22')
        proof=dict(objects=objects,reads=len(objects),elapsed_ns=123,namespace=initial['namespace'],launcher=launcher)
        return proof,fixture,initial

    def test_namespace_prerequisites(self):
        for launch in (True,False):
            proof,fixture,pod=self.example(launch)
            self.assertEqual(prerequisites.receipt(proof,fixture,pod,launch)['pod_uid'],pod['uid'])
            for k,v in [('launcher',not launch),('namespace','run-rgs-other'),('reads',0),('elapsed_ns',15_000_000_000),
                        ('elapsed_ns',-1),('objects',{})]:
                with self.subTest(key=k),self.assertRaises(ValueError):
                    prerequisites.receipt(dict(proof,**{k:v}),fixture,pod,launch)
            for k,v in [('name','other'),('uid',''),('uid',pod['uid']),('resourceVersion','')]:
                bad=deepcopy(proof)
                bad['objects']['serviceaccount'][k]=v
                with self.assertRaises(ValueError):prerequisites.receipt(bad,fixture,pod,launch)
            if launch:
                bad=deepcopy(proof)
                del bad['objects']['configmap']
                with self.assertRaises(ValueError):prerequisites.receipt(bad,fixture,pod,True)
                bad=deepcopy(fixture)
                bad['spec']['volumes'][0]['projected']['sources'][1]['configMap']['name']='other'
                with self.assertRaises(ValueError):prerequisites.receipt(proof,bad,pod,True)
            fixture['spec']['automountServiceAccountToken']=True
            with self.assertRaises(ValueError):prerequisites.receipt(proof,fixture,pod,launch)

    def test_namespace_inventory(self):
        with TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            root=Path(tmp)
            for group in ('controls','challenges'):
                for src in (EXPERIMENTS/INTERRUPTED/group).iterdir():
                    if not (src/'initial.json').exists():continue
                    d=root/group/src.name
                    d.mkdir(parents=True)
                    if group=='challenges':
                        (d/'request.json').write_bytes((src/'request.json').read_bytes())
                    launch=bool(data(src/'fixture.json')['spec'].get('initContainers'))
                    for key,obj in zip(('namespace-ready','fixture','initial'),self.example(launch,src)):
                        (d/(key+'.json')).write_text(json.dumps(obj))
            registry=Registry()
            prerequisites.qualify(registry,root)
            self.assertGreaterEqual(len(registry.prerequisites),6)
            with self.assertRaises(ValueError):prerequisites.qualify(registry,root)
            (root/'controls/sc02/namespace-ready.json').unlink()
            with self.assertRaises(FileNotFoundError):prerequisites.qualify(Registry(),root)

    def test_prerequisite_order(self):
        root=EXPERIMENTS/BASE
        for path,admit in [('pilot.py',"initial=json.loads(kub('create'"),('controls.py',"meta=json.loads(kub('create"),
                           ('tooling/diagnostic.py','issue(d,mode,po,obs)')]:
            source=(root/path).read_text()
            mark=source.index("'namespace-ready.json'")
            self.assertLess(source.index('namespace_ready import ready'),mark)
            self.assertLess(mark,source.rindex(admit))
        self.assertIn('namespace-ready.json',(root/'orchestrate.py').read_text())


class Attribution(unittest.TestCase):
    def test_ambiguous_connections_and_reuse(self):
        unique_matching({1:{8,9},2:{9}},{1:8,2:9})
        for graph,pairs in [({1:{8,9},2:{8,9}},{1:8,2:9}),({1:{8},2:{8}},{1:8,2:8}),({1:{8,9}},{1:9}),
                            ({1:set()},{1:8})]:
            with self.assertRaises(ValueError):unique_matching(graph,pairs)
        with self.assertRaises(ValueError):syscalls(['probe-5  1.122334: sys_connect( '])

    def test_clock_uncertainty(self):
        self.assertEqual(activation_phase(8999,10000,11000),'pre')
        self.assertEqual(activation_phase(12001,10000,11000),'post')
        for ns in (9000,10500,12000):
            with self.assertRaises(ValueError):activation_phase(ns,10000,11000)
        with self.assertRaises(ValueError):activation_phase(0,10000,2010001)
        with self.assertRaises(ValueError):Anchors([]).bound(11000)
        def packet(t,p):
            return dict(status='observed',**{'t'+str(k+1):{'monotonic_ns':n} for k,n in enumerate((p,t,t+1,p+10))})
        self.assertEqual(Anchors([packet(2,1),packet(4000,49999991)]).bound(2000),(1,50000001))
        with self.assertRaises(ValueError):Anchors([packet(2,1),packet(4000,49999992)]).bound(2000)


class Archive(unittest.TestCase):
    def test_historical_only(self):
        x=EXPERIMENTS/HISTORY
        old=C/'protocol'/HISTORY/'slots.csv'
        self.assertEqual(sha(old),'c13bba907dc33b964ed6e1523481eb37d2fa19cdee80617d440227a482cc3d5c')
        self.assertEqual(sha(x/'SHA256SUMS'),'c2c960c473b13a4f38ee77bfd71489691d433f4870f909a5de5380b3b28337bb')
        self.assertEqual(sha(x/'ledger.jsonl'),'fcce290d0132917c712ef7c6c2697511bb3a7c24b8e2cdc245ec5512758fb3eb')
        self.assertTrue((x/'HOLD.json').is_file())
        verify_hashes(x)
        verify_hashes(x,'freeze.sha256')
        boot=data(x/'enrolled.json')['worker']['boot']
        self.assertEqual(len(controls(x,boot)),2)
        event=rows(x/'ledger.jsonl')
        assert_release(x,clock(event[-1]['utc']))
        groups=ledger(event,table(old),HISTORY,1)
        self.assertEqual(len(groups),44)
        verifier=signature_reader()
        pilots=rows(x/'pilots.jsonl')
        self.assertEqual(len(pilots),8)
        samples=[inspect(x,pilots[i:i+2],boot,verifier,pilot=True) for i in range(0,8,2)]
        self.assertEqual(sorted((z['version'],z['condition']) for z in samples),CELLS)
        items=[inspect(x,g,boot,verifier) for g in groups]
        for key in (*PRIORITY,'report'):
            self.assertEqual(len({z[key] for z in items+samples}),48)
        for i in range(0,44,4):
            self.assertEqual(sorted((z['version'],z['condition']) for z in items[i:i+4]),CELLS)
        totals={k:sum(z[k] for z in items) for k in ('calls','pre','post','witness','denied','missing','discordant','forbidden_discordant')}
        self.assertEqual(totals,dict(calls=44000,pre=1099,post=0,witness=22000,denied=20901,missing=1898,
                                     discordant=300,forbidden_discordant=150))
        print('R3 archive only, 11 blocks and 4 excluded pilots.',totals)
        print('R3 max local ns',max(z['max_local_ns'] for z in items),'max TQ1 width ns',max(z['max_width_ns'] for z in items))


if __name__=='__main__':unittest.main()
