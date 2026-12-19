"""Additional descriptive populations for A3. Never change which series was retained."""
import csv
from a3_analysis import _quantile_ms
from verify import need


def read(dest, name):
    with (dest / (name + ".csv")).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def estimates(rows):
    measured = [r for r in rows if r["total_ns"]]
    total = [int(r["total_ns"]) for r in measured]
    long = [r for r in measured if int(r["total_ns"]) > 1_000_000_000]
    pairs = [r for r in long if r["residual_ns"]]
    ns = sum(int(r["total_ns"]) for r in pairs)
    residual = sum(int(r["residual_ns"]) for r in pairs)
    return dict(attempts=len({r["attempt"] for r in rows}), starts=len(rows),
                discordant=sum(not r["matched"] for r in rows), measured=len(total),
                median_ms=_quantile_ms(total), p95_ms=_quantile_ms(total, 95),
                over_1s=len(long), long_pairs=len(pairs),
                pre_larger=sum(int(r["pre_ns"]) > int(r["residual_ns"]) for r in pairs),
                long_residual_pct=(100*residual/ns if ns else None))


def results(dest):
    archives = {r["attempt"]: r for r in read(dest,"archives") if r["phase"] == "primary"}
    primary = [dict(r, matched=True) for r in read(dest,"times") if r["phase"] == "primary"]
    extra = read(dest,"superseded")
    for r in extra:
        r["matched"] = all(r[k] == "True" for k in ("identity_match","generation_match",
                                                    "readiness_match","api_cri_match","clock_valid"))
    rows = primary + extra
    need(len(rows) == len({r["uid"] for r in rows}) == sum(int(a["created"]) for a in archives.values()),
         "sensitivity UID coverage")
    for n in (1, 10, 50):
        group = [r for r in rows if int(r["concurrency"]) == n]
        variants = dict(retained=[r for r in group if archives[r["attempt"]]["result"] == "accepted"],
                        first_per_slot=[r for r in group if not archives[r["attempt"]]["retry_of"]],
                        all_attempts=group,
                        concordant_logs=[r for r in group if r["matched"]])
        for name, sample in variants.items():
            yield dict(concurrency=n, population=name, **estimates(sample))
