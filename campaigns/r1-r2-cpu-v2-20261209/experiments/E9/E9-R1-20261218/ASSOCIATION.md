# E9 policy updates and open failures

This exploratory analysis asks which Pods saw failed opens, whether those Pods
received policy updates, and how the failure seconds line up with the agent's
local readiness record. The deployment remains the unit of replication. The
registered activity and signature endpoints are unchanged.

Run after the [activity](ACTIVITY.md) and [timing](TIMING.md) audits of the
same verified exports. Use Python 3.10 or later and a new destination.

```sh
python3 -B -m unittest -v test_timing_association
python3 -B timing_association.py /tmp/e9-replay /tmp/e9-replay/association
```

The first argument must contain `activity/by_trial.csv`, `activity/by_uid.csv`,
`activity/adverse_seconds.csv` and `timing/requests.csv`. The program checks
attempt, slot, worker and UID matches, initial decisions, update versions,
second boundaries, failure histograms and trial totals. The number of trials
returned covers only those present in both audits. Consult campaign coverage
for outstanding trials and technical retries.

## Reading the throughput results

All four conditions below use 50 Pods, ten rules and one scheduled update
every ten seconds. Each trial has 18 distinct Pods receiving one update each
and 32 receiving none after initialization. The table shows each repetition
separately. Affected means at least one open returned Linux EPERM.

| Offered opens/s | Condition | Affected among 18 updated | Affected among 32 untouched | EPERM calls |
|---:|:---|:---|:---|:---|
| 1,000 | E1000 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| 10,000 | P50 | 0 / 0 / 15 | 0 / 0 / 0 | 0 / 0 / 15,000 |
| 50,000 | E50000 | 14 / 11 / 11 | 0 / 0 / 0 | 69,956 / 54,959 / 54,963 |
| 100,000 | E100000 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |

At 50,000 opens/s, each affected Pod's final EPERM bin contained the worker
readiness mark. The pilot received confirmation 5.056–6.353 s after issuing
the request for affected Pods and 4.403–5.005 s for the other updated Pods
across these three trials. At 100,000 opens/s all 54 receipt delays were
1.110–4.668 s. Within P50, only repetition 3 recorded EPERM, again with the
last affected bin containing the mark for each of the 15 Pods. This pattern
supports investigating the timing of policy changes. It establishes neither
a five-second threshold nor a causal effect of throughput. Receipt delays
include notification and collection time. Update order and Pod selection
follow a fixed schedule, so placement, scheduling phase and trial effects
can also contribute.

Use U0 as the no-update control at 10,000 offered opens/s. Read
`no_request_eperm_uids`, `no_request_eperm` and `no_request_attempted` in
each U0 row. All three U0 trials show zero EPERM across all 50 Pods. U0
does not control for every throughput. The same-trial untouched Pods supply
an additional descriptive comparison at each throughput.

## Tables and timing rules

- **by_trial.csv** gives counts for the full 180 s window. `failed` includes
  all failed opens. `eperm` counts only errno 1. Missed offers and close
  failures are separate in the activity audit. `offered_s` is the scheduled
  aggregate rate. `requested` counts Pods. `updates`, `confirmed`,
  `unconfirmed`, `late` and `marks` count versions after initialization.
  Confirmations include those received during follow-up. `late` is the
  subset received at or after the window end.
- **by_uid.csv** partitions Pods by post-initial requests. `no_request`
  has none, `unconfirmed_only` has requests without any matching receipt,
  and `confirmed` has at least one match. A Pod in the last group can also
  have unconfirmed versions. These are whole-window counts, so the presence
  of an update request alone says nothing about when an error occurred.
- **updates.csv** includes each requested version from v2 onward. The
  pilot-clock interval `receipt_delay_ms` runs from request begin to first
  matching receipt. A missing receipt leaves the delay and mark comparisons
  blank. The version may still have been applied. A receipt without a
  worker timestamp contributes only to receipt timing. For bounds on the
  cross-machine activation event use `timing/requests.csv`.
- The worker's monotonic clock supplies both `worker_mark_ns` and the
  generator window start for that UID. The zero-based mark bin is the
  floor of their difference in seconds. Adjacent and containing bins give
  EPERM counts for that UID. Blank bins lie outside the window or lack a
  mark. Overlapping neighborhoods of repeated updates must never be summed.
  The mark records agent readiness. The generator groups calls by second,
  so it cannot resolve individual call ordering within that second.
- The `single_` timing comparison requires exactly one requested update
  with a confirmed worker mark. It excludes every UID with multiple
  requests even if only one was confirmed. `before`, `containing` and
  `after` partition EPERM calls by measured bin relative to the mark bin.
  `single_last_eperm_in_mark_bin_uids` counts affected UIDs whose last
  EPERM bin equals that bin. Divide by `single_eperm_uids` only when
  positive. Receipt minima, medians and maxima for this subset are split
  by presence of EPERM. Empty delay groups have blank estimates. A zero
  count of eligible UIDs provides no information about mark timing.
