"""Report timing discrepancies without modifying or calibrating source records."""
import json
from pathlib import Path
import sys
from verify_time import verify_samples

HERE = Path(__file__).resolve().parent


def cross_host_interval(local_ns, remote_ns, offset, uncertainty_ns=0):
    """offset bounds remote minus local clock at the event, in ns. No extrapolation."""
    if offset is None:
        return {"order":"indeterminate", "reason":"no applicable offset bounds"}
    lower, upper = offset
    if not all(type(v) is int for v in (local_ns,remote_ns,lower,upper,uncertainty_ns)):
        raise ValueError("Integer nanoseconds required")
    if lower > upper or uncertainty_ns < 0:
        raise ValueError("Invalid uncertainty")
    lo = remote_ns - local_ns - upper - uncertainty_ns
    hi = remote_ns - local_ns - lower + uncertainty_ns
    return {"lower_ns":lo, "upper_ns":hi,
            "order":"local_first" if lo > 0 else "remote_first" if hi < 0 else "indeterminate"}


def read(path):
    data = path.read_bytes()
    if not data.endswith(b"\n"):
        raise ValueError("Incomplete clock record")
    return [json.loads(row) for row in data.splitlines()]


def compare(samples, extra):
    verify_samples(samples)
    offsets = []
    first = samples[0]
    for row in samples:
        wall = row["utc_ns"] - first["utc_ns"]
        mono = row["elapsed_ns"] - first["elapsed_ns"]
        offsets.append(wall - mono)
    increments = [b-a for a,b in zip(offsets,offsets[1:])]
    if len(extra)!=3 or any(s["end_ns"] < s["start_ns"] for s in extra):
        raise ValueError("Invalid supplemental reading")
    for x,y in zip(extra,extra[1:]):
        if any(y[k] <= x[k] for k in ("utc_ns","start_ns","end_ns","raw_ns")):
            raise ValueError("Non-increasing supplemental clock")
    if not first["utc_ns"] <= extra[0]["utc_ns"] < extra[-1]["utc_ns"] <= samples[-1]["utc_ns"]:
        raise ValueError("Supplement outside the writer session")
    lo = extra[-1]["start_ns"] - extra[0]["end_ns"]
    hi = extra[-1]["end_ns"] - extra[0]["start_ns"]
    return dict(observations=len(offsets), utc_span_ns=wall, monotonic_span_ns=mono,
                utc_minus_monotonic_ns=offsets, final_difference_ns=offsets[-1],
                min_minute_change_ns=min(increments), max_minute_change_ns=max(increments),
                difference_ppm=round(offsets[-1]*1_000_000/mono,3),
                supplemental=dict(observations=len(extra), monotonic_span_bounds_ns=[lo,hi],
                                  realtime_span_ns=extra[-1]["utc_ns"]-extra[0]["utc_ns"],
                                  raw_span_ns=extra[-1]["raw_ns"]-extra[0]["raw_ns"]),
                retroactive_correction=False, cross_host_latency_qualified=False)


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    observations = [row for i in (20,40,60) for row in read(root/f"minute-{i}.jsonl")]
    print(json.dumps(compare(observations,read(root/"clock-controls.jsonl")),indent=2))
