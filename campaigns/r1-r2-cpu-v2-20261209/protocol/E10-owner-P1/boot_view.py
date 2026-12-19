"""Bounded read-only retry for the first instance-view read after start.
The platform adapter checks the resource and security properties on each read.
Only an absent power code is transient. A power state is never inferred.
"""
import time


class MissingPowerState(ValueError):
    pass


def checked_statuses(statuses):
    if not statuses:
        raise MissingPowerState("no instance power code")
    if len(statuses) != 1 or statuses[0]["code"] not in {
            "PowerState/" + s for s in ("starting", "running", "deallocated",
                                         "deallocating", "stopped", "stopping")}:
        raise ValueError("ambiguous or invalid instance power code")
    return statuses


def first_view(fetch, guard, log, clock=time):
    # The outer request expires at 91 s. The last CLI read may take 39 s.
    begin = clock.monotonic()
    for attempt in range(1, 9):
        guard()
        elapsed = clock.monotonic() - begin
        if not 0 <= elapsed < 35:
            raise TimeoutError("instance view not confirmed in time")
        try:
            view = fetch("view")
        except MissingPowerState:
            log("boot-view-unconfirmed", attempt=attempt)
            if attempt == 8:
                raise
            clock.sleep(1.5)
            continue
        guard()
        if not 0 <= clock.monotonic() - begin < 78:
            raise TimeoutError("instance view expired")
        return view
