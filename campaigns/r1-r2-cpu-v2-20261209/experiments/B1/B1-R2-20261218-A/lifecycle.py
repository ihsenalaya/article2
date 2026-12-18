"""One acquisition owner and one outer supervisor. Transport is supplied separately."""
from supervisor import Limits,monitor,Stop
from reservation import ROLES,validate,start_limit_s,duration_s,clocks
from policy_s import clean_snapshot,require
import time,os
def guarded(lease,adapter,argv,lock,poll=1,grace=60):
    validate(lease)
    key=lease['reservation_id']
    require(key and len(key)>=16 and adapter.boot()==lease['boot'],'reservation identity')
    machine_ids=lease['identities']
    require(set(machine_ids)==set(ROLES) and len(set(machine_ids.values()))==3,'scope')
    limits=Limits(lease['clock_origin']['utc_ns']/1e9,lease['clock_origin']['tick_ns']/1e9,idle=300,
                  cutoff=start_limit_s(lease),clock=clocks.LeaseClock(lease))
    def scope(token):
        require(token==key and adapter.owner()==token,'foreign reservation')
        owned=adapter.reserved(token)
        require(owned and set(owned)<=set(ROLES),'outside scope')
        for role,identity in owned.items():
            require(machine_ids[role]==identity==adapter.identity(role),'replaced resource')
        return dict(owned)
    def restore(token):
        group=scope(token)
        if 'runtimeguard-worker-a' in group and adapter.staged(token):
            state=adapter.restore(token,timeout=660)
            require(state['initial']==state['current'] and state['agent_restored'] and state['manager_restored']
                and state['service_active'] and not state['runtimeclass'],'restoration')
            clean_snapshot(state['maps'])
    def release(token):
        # Record all attempted operations even if one of the three calls fails.
        errors=[]
        for role,identity in scope(token).items():
            try:adapter.deallocate(token,role,identity,timeout=75)
            except Exception as e:errors.append(e)
        if errors:raise errors[0]
    def confirm(token):
        group=scope(token)
        views={r:adapter.instance_view(r) for r in group}
        adapter.save_views(token,views)
        # A lost clock sample must never suppress release. The evidence checker also tests deadlines.
        restored_by=lease['clock_origin']['utc_ns']+round(duration_s(lease)*clocks.NS)
        return all(v=='PowerState/deallocated' for v in views.values()) and time.time_ns()<restored_by
    monitor(lock,limits,adapter.owner,argv,adapter.acquisition_sequence,restore,release,confirm,poll=poll,grace=grace)

def incident():
    # Simulated elapsed times from the recorded checkpoint and operator observation.
    from linkage import R,get
    from datetime import datetime
    obj=get(R/'audit/incident.json')
    t=get(R/'reservation.json')
    checkpoint=datetime.fromisoformat(obj['last_fixture_export_utc'].replace('Z','+00:00')).timestamp()-t['epoch']
    now=obj['elapsed_utc_seconds'];boot=obj['elapsed_boottime_seconds']
    clock=Limits(0,0,300)
    return dict(exit_code=obj['controller_exit_after_export'],idle_seconds=round(now-checkpoint,3),
        idle_minutes=round((now-checkpoint)/60,3),clock_delta_seconds=round(now-boot,3),
        clock_result=clock.veto(now,boot,checkpoint),no_progress_result=clock.veto(now,now,checkpoint),
        git_rechecks=sum('92288b9c' in s for s in (R/'audit/publications.log').read_text().splitlines())-1)
