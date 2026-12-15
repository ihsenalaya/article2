"""Conservative mappings in integer nanoseconds. No clock-rate extrapolation."""


def valid_interval(pair):
    return (len(pair)==2 and all(type(x) is int for x in pair) and pair[0]<=pair[1])


def causal_window(sample):
    """Both remote markers occurred between send-side and receive-side pilot readings."""
    if sample["status"]!="observed":
        return None
    t1,t2,t3,t4 = (sample[k]["monotonic_ns"] for k in ("t1","t2","t3","t4"))
    if not valid_interval((t1,t4)) or not valid_interval((t2,t3)):
        return None
    return (t1,t4)


def map_event(x, anchors, boot, error_ns=0):
    """Enclose a future event between same-boot anchors.

    Input anchors are triples (remote monotonic, pilot enclosing pair, boot).
    Use only anchors outside the event's full capture uncertainty. Callers must
    first separate hosts, pilot boots, time namespaces and continuous series.
    """
    if type(x) is not int or type(error_ns) is not int or error_ns<0 or not boot:
        raise ValueError("Invalid local event")
    left, right = [], []
    for remote,window,identity in anchors:
        if identity!=boot or window is None:
            continue
        if not valid_interval(window):
            raise ValueError("Invalid anchor")
        if remote < x-error_ns:
            left.append(window[0])
        if remote > x+error_ns:
            right.append(window[1])
    if not left or not right or max(left)>min(right):
        return None
    return (max(left),min(right))


def compare(a,b,budget_ns,threshold=0):
    """Interval for event B minus A in the common pilot domain."""
    if a is None or b is None:
        return None,"indeterminate"
    if not valid_interval(a) or not valid_interval(b) or budget_ns<0:
        raise ValueError("Invalid interval")
    lo,hi = b[0]-a[1],b[1]-a[0]
    if hi-lo>budget_ns or lo<=threshold<=hi:
        return (lo,hi),"indeterminate"
    return (lo,hi),"above" if lo>threshold else "below"


def age_gate(report_utc_s,verifier_utc_ns):
    """Apply the inclusive 15 s integer-age rule only to a bounded UTC interval."""
    if verifier_utc_ns is None:
        return "indeterminate"
    if not valid_interval(verifier_utc_ns) or type(report_utc_s) is not int:
        raise ValueError("Invalid UTC inputs")
    a,b = (x//1_000_000_000-report_utc_s for x in verifier_utc_ns)
    if a<0 or a<=15<b:
        return "indeterminate"
    return "within" if b<=15 else "outside"
