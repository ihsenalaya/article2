"""Reservation-scoped watchdog logic. No infrastructure credentials, provider CLI or start operation.
Run from an independent environment with a scoped provider adapter during an approved session.
"""
from dataclasses import dataclass
import re,time
from decimal import Decimal

@dataclass(frozen=True)
class Reservation:
    resource:str
    lease:str
    start:int
    deadline:int
    margin:int
    rate:str
    ceiling:str
    def check(self,allowed):
        if self.resource!=allowed or not re.fullmatch(
            r"/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[\w.-]+/providers/Microsoft.Compute/virtualMachines/[a-zA-Z0-9-]+",
            self.resource) or not self.lease or not 0<self.margin<self.deadline-self.start:
            raise ValueError("unapproved scope")
        rate,cap=Decimal(self.rate),Decimal(self.ceiling)
        if not (rate.is_finite() and cap.is_finite() and 0<rate and
                rate*(self.deadline-self.start)<=3600*cap):
            raise ValueError("invalid ceiling")

def verify_scope(vm,plan):
    # Both reads and the provider's conditional operation must bind the lease.
    if (vm["id"],vm["lease"],vm["size"])!=(plan.resource,plan.lease,"Standard_NCC40ads_H100_v5"):
        raise ValueError("reservation identity drift")

def guard(plan,allowed,provider,heartbeat,log,alarm,utc=time.time,mono=time.monotonic,sleep=time.sleep):
    plan.check(allowed)
    t0,m0=utc(),mono()
    if t0<plan.start:raise ValueError("not yet reserved")
    stopping=False
    def note(message):
        try:log(message)
        except Exception:pass
    def warn(message):
        try:alarm(message)
        except Exception:pass
    for _ in range(max(1,plan.deadline-plan.start+5)):
        now,elapsed=utc(),mono()-m0
        remaining=plan.deadline-max(now,t0+elapsed)
        if not stopping:
            try:
                beat=heartbeat()
                stopping=(abs(now-t0-elapsed)>5 or remaining<=plan.margin or
                    beat["lease"]!=plan.lease or beat["progress"] is not True or
                    not 0<=now-beat["utc"]<=15 or beat["abort"] is not False)
            except Exception:
                stopping=True
        if not stopping:
            sleep(min(2,remaining-plan.margin))
            continue
        try:
            vm=provider.view(plan.resource)
            verify_scope(vm,plan)
            if vm["power"]!="PowerState/deallocated":
                provider.deallocate_if_owner(plan.resource,plan.lease)
                vm=provider.view(plan.resource)
                verify_scope(vm,plan)
            note(dict(utc=utc(),state=vm["power"]))
            if vm["power"]=="PowerState/deallocated":
                return dict(confirmed=True,in_time=utc()<=plan.deadline and mono()-m0<=plan.deadline-t0)
            warn("deallocation unconfirmed")
        except ValueError:
            warn("scope conflict")
            raise
        except Exception:
            warn("provider failure")
        if remaining<=0:break
        sleep(min(2,remaining))
    warn("unconfirmed at deadline, independent escalation required")
    raise RuntimeError("deallocation unconfirmed")
