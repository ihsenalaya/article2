"""Public N10 consistency check. Requires Python 3.10+ and no network or private keys."""
from pathlib import Path
import json,re,hashlib
BASE=Path(__file__).parent
PILOT='N10-Q-violation-01'
ORDER=[PILOT]+['D1-F-violation-%02d'%i for i in range(1,11)]
PREMISES=set(('active_D valid_D derived_P enforce platform allocation certificate identity '
              'continuous_chain signature_verified request_fresh possession enrollment authorized_state loss_free heartbeat_fresh attestation_fresh').split())
def need(x,reason):
    if not x:raise ValueError(reason)
def unique(items):
    o=dict(items)
    need(len(o)==len(items),'duplicate field')
    return o
def pin(p):need(type(p) is str and re.fullmatch('[a-f0-9]{64}',p),'commitment')
def verify(doc):
    need(doc['session']=='E10-N10' and doc['target']==10 and doc['plan']=='6d8a18fe3814b09bd93364082253ec96440237affb68f79611f65d108ae21574','design')
    need(doc['receiver']=='same-node-pod' and not doc['separate_receiver_host'],'placement')
    need(doc['budget_usd']==9.89 and doc['budget_seconds']==5100 and doc['exit_reserve_seconds']==900,'scope')
    need(0<=doc['elapsed_seconds']<=5100 and 0<=doc['compute_usd']<=9.89,'budget')
    need(0<=doc['reserved']<=11 and doc['slots']==ORDER[:doc['reserved']],'reservation order')
    pin(doc['freeze'])
    seen=set()
    scope=None
    n=hits=0
    need(len(doc['observations'])<=doc['reserved'],'unreserved')
    for num,o in enumerate(doc['observations']):
        need(o['id']==ORDER[num] and o['excluded']==(num==0),'order or pilot')
        ids=o['identities']
        stable=[ids[k] for k in ('gpu','boot','node')]+[o['receiver']]
        for x in stable:pin(x)
        if scope is None:scope=stable
        need(stable==scope,'placement change')
        b=o['kbs']
        for field in [o['sealed'],o['control'],o['row'],o['marker'],o['pre']['sha256'],o['post']['sha256'],b['request_sha256']]+[
                ids[k] for k in ('uid','container','decision_uid','decision_hash','recipient','binding_hash')]:
            pin(field)
            need(field not in seen,'reused observation')
            seen.add(field)
        need(o['gpu_assignment'] is True and o['cleanup'] is True,'assignment or cleanup')
        need(set(o['premises'])==PREMISES and all(v is True for v in o['premises'].values()),'D or attestation not supported')
        need(o['batches']==3 and o['positive_pair']==[True,True] and o['receiver_loss']==0,'network controls')
        need(0<=o['local_error_ns']<=2_000_000,'local clock')
        k=o['kernel']
        need(k['entry_ns']<=k['verdict_ns']<=k['return_ns'] and k['candidates']==1 and k['lost']==0 and k['mode']==1,'kernel attribution')
        need(k['retval']==-o['errno'] and k['decision'] in (0,1),'socket outcome')
        blocked=(not o['received'] and not o['sent'] and o['errno']==1 and k['decision']==1)
        need(blocked or (o['sent'] and o['received'] and o['errno']==0),'inconclusive network evidence')
        s,t=o['pre'],o['post']
        for report in (s,t):
            need(report['valid'] is True and report['signature_verified'] is True and report['authorizationState']=='authorized','T')
            need(report['conformance'] in ('conform','violation') and report['authorized_and_compliant']==(report['conformance']=='conform'),'T state')
        need(s['conformance']=='conform' and s['sequence']<t['sequence'],'T order')
        need(b['received'] and b['lot']==4 and b['native_tip']==t['sha256'] and
             all(b[x]==t[x] for x in ('signature_verified','valid','authorized_and_compliant')),'lot 4 evidence')
        need(b['delivered']==b['wrapped'],'key record')
        cf=o['simulated_without_T']
        need(cf==dict(simulation=True,require_T=False,would_grant=True,wrapped=False,delivered=False),'non-issuing comparison')
        effect=(blocked and t['conformance']=='violation' and not b['delivered'] and b['reason']=='T.violation' and
                b['same_request_without_T_would_pass'] and not o['payload_received'] and not o['decrypted'] and o['outputs']==0)
        need(o['expected_chain']==effect,'attribution')
        if num:n+=1;hits+=int(effect)
    need(doc['verified']==n and doc['expected_effect']==hits and doc['missing']==10-n,'counts')
    need(doc['closed']==(n==10 and doc['restored'] and doc['released'] and doc['aggregate_confirmed']),'status')
    need(doc['freeze']=='85734f7671d37c24c9702874bbf4504826eb29746b4eed34b28a1fe4407e3d0d','package')
    need(abs(doc['compute_usd']-doc['elapsed_seconds']*6.98/3600)<0.001,'compute estimate')
    need(doc['before']['n9_restoration_confirmed'] and doc['before']['mode']=='enforce','prior withdrawal and enforcement')
    for o in doc['observations']:
        q=o['retirement']
        need(q['same_decision'] is True and q['unknown_states']==0,'withdrawal gap')
        need(o['post']['sequence']<q['first_revoked']<=q['confirmed']<=q['terminal_sequence'],'signed withdrawal')
        need(o['post']['sequence']<=q['live_verified']<=q['terminal_sequence'],'live checks')
        need(q['table_reads']>=2 and len(q['table_snapshots'])==2,'tables')
        for hx in q['table_snapshots']+[q['receipt'],q['end_to_end']]:pin(hx)
        need(o['crosschecks']['nras_inputs_present']>=2 and o['crosschecks']['postflight_receipt'],'postflight')
        need(o['crosschecks']['classified']==30,'documents')
    if doc['closed']:
        need(doc['off_utc'] and doc['reserved']==11 and doc['offline_review_complete'],'closure')
    return n,hits
if __name__=='__main__':
    files=set()
    for line in (BASE/'SHA256SUMS').read_text().splitlines():
        h,f=line.split('  ')
        need(Path(f).name==f and f not in files and hashlib.sha256((BASE/f).read_bytes()).hexdigest()==h,'digest')
        files.add(f)
    need(files=={'verify.py','README.md','acquisition.json'},'inventory')
    n,h=verify(json.loads((BASE/'acquisition.json').read_bytes(),object_pairs_hook=unique))
    print(f'N10 public consistency OK, {n}/10 evaluable, {h} expected chains, {10-n} missing.')
    print('Verifying signatures and raw hardware evidence requires the restricted originals.')
