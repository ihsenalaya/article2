"""Generate preflight artefacts without changing the historical templates."""
from linkage import *
from roster import roster,render
from estimate import forecast
from policy_s import sha
from qualification import SPEC
import hashlib
def create():
    prior=get(N/'manifest.json')
    design=prior['design']
    design.update(seed=Path(__file__).resolve().parent.name+'/balanced-v1',proposed_release_minutes=360,proposed_stop_new_minutes=330)
    design.pop('s8_candidate',None)
    prior.update(id=Path(__file__).resolve().parent.name,design=design,
        prior_experiment=R.name,source_commit='a044349d12a0dd84d7b282d9de7c549c7fdf7f4d',
        slots_sha256=hashlib.sha256(render().encode()).hexdigest(),
        timing=dict(no_auto_extension=True,proposed_limit_seconds=21600,proposed_stop_new_seconds=19800,
            formal_admission_by_seconds=8400,proposed_max_compute_usd=7,release_reserve_minutes=30,rate_reference_usd_h=1.059),
        qualification_only={k:dict(max_fixtures=v[0],max_seconds=v[1],delayed_read_s=169) for k,v in SPEC.items()})
    return prior
def verify_images():
    declared=create()['images']
    raw=get(R/'images.json')
    effective={**raw,'baseline-agent':get(R/'leaf.json')['digest']}
    for k,v in declared.items():require(effective[k]==v,'effective digest '+k)
    require(declared['baseline-agent'].endswith('sha256:6843263bd22c8da29641a668b6ddcdfb2405c3e79a2e7f3c76b7c395303edb1f'),'baseline')
    require(declared['revision-agent'].endswith('sha256:427211f3654d78208b95f17205b96b5fb5de054a53f2ca035ca64b4e48f74010'),'revision')
    observed=Counter()
    for group,arm in [('challenges','baseline'),('controls','revision')]:
        for d in (R/group).iterdir():
            a=get(d/'agent-before.json')
            require(a==get(d/'agent-after.json') and a['image']==declared[arm+'-agent'] and not a['restarts'],'live identity')
            require(get(d/'fixture.json')['spec']['containers'][0]['image']==declared['common-probe'],'probe spec')
            observed[arm]+=1
    registry={x['ref'] for x in get(R/'registry.json') if x['ref'].endswith(x['sha256'])}
    require(set(declared.values())<=registry,'archived registry digests')
    return dict(observed=observed,legacy_baseline_field=raw['baseline-agent'],effective=declared)
if __name__=='__main__':print(json.dumps(create(),sort_keys=True,indent=2))
