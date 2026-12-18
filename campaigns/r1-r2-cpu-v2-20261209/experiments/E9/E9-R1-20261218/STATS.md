# E9 trial-level analysis

Use Python 3.10 or later. The program runs offline with the standard library.
The output directory must be new. For example, with a predeclared requirement
to measure the achieved rate and event losses as well as both UID counts, run

```sh
python3 -B test_e9_stats.py -v
python3 -B e9_stats.py roster.csv attempts.jsonl summaries --require achieved_ops_s,lost_events
```

## Input contract

The frozen UTF-8 roster has CSV columns `slot,condition,repeat,pods`. Each
planned position has one unique slot and one positive integer repetition
number within its condition. A condition must identify the entire fixed
configuration, including placement, maxPods, build and resource limits.
Include those details in extra CSV fields for traceability. Give shared
positions a single slot and cross-reference their reviewer questions in an
extra field. Keep different protocol versions in separate rosters.

The JSON Lines input contains one record per formal attempt, in acquisition
order. Record `slot`, globally unique `attempt`, `status`, and a `metrics`
object of numeric scalars, with units in the names. The collector supplies
the measurement window, UID verification and source evidence keyed by
attempt. The summary consumes these verified measurements. It cannot
establish simultaneity or signature validity from counts alone.

- Use `ok` for an interpretable trial, including measured losses,
  underachievement and saturation. No later attempt may reuse that slot.
- Use `invalid` with a nonempty `reason` for a documented technical
  exclusion. Indicate an interrupted run with `"finished":false`. A technical
  retry has the same slot and a new attempt ID. Retain the excluded record and
  all available measurements. Leave unattempted slots absent from the log.
- For each trial, `active_pods` counts distinct requested UIDs simultaneously
  satisfying placement, policy activation, Running, Ready and independently
  observed nonzero activity in the common window. `signed_pods` counts the
  subset with a signed report for that window. Both counts are mandatory.
  `active_fraction` is active divided by requested. `signed_fraction` is
  signed divided by active and is undefined when no UID was active.
- Before analysis, specify all other universally required metrics with
  `--require`. Missing or JSON null values stay missing. A required missing
  value leaves its slot incomplete. An absent conditional metric contributes
  no observation to that metric's estimate. Explain any inapplicable metric
  in the record. Distinguish such cases from a measured zero.

## Reconciliation and interpretation

`trials.csv` retains all attempts and an explicit row for each unattempted
position. `input_line` is the one-based JSON Lines source record.
`coverage.json` includes the SHA-256 digests of both input files, planned
and attempted counts, finished attempts, retries, excluded attempts and
outstanding slots. Exit 0 means every planned slot has an evaluable record
for all required metrics. Exit 2 indicates outstanding slots. Inconsistent
or ambiguous identifiers, impossible accepted counts, invalid inputs or
an existing output folder cause exit 1. Completeness is relative to the
supplied roster and metric list. Check the planned design separately.

`stats.csv` shows one row per condition and metric, including the underlying
attempt IDs. The sampling unit is the trial. A trial receives one vote
regardless of workload, number of active Pods or report count. The table
gives the range, median, arithmetic mean and sample standard deviation.
For at least two observations, it includes the two-sided Student interval
for the mean, using `mean ± t(0.975, n−1) × sd / sqrt(n)`. The critical value
uses six decimal places, conservatively using 30 degrees of freedom above
31 trials. No variance or interval is reported for a single trial.

Read this 95% interval descriptively. Its nominal coverage presupposes
independent, approximately Gaussian trial outcomes, which small samples
cannot establish. Limits remain unclipped, including for fractions.
A mean of trial-level fractions estimates the average trial fraction.
For latency quantiles, report the individual trial values or recompute
pooled quantiles from raw observations. The arithmetic mean of per-trial
quantiles does not estimate a pooled quantile. The analysis makes no
linearity or extrapolation assumption.

## Worker summaries

`summary.resources(folder, nodes, duration=180)` reads each worker's
`plan.json`, `load.json`, `stats.jsonl`, `summary.json` and `cycles.jsonl`
under the `a-` or `b-` prefix. Its second return value is the set of probe
names with a successful open in **every** measured second. Before counting
an active UID, intersect this set with the separate placement, identity,
application and readiness evidence. A missed offer never counts as an
attempt. Count successful opens as attempts minus failed opens, and
record close errors separately. A measured saturation can produce a
zero rate. The cost per successful open is then undefined.

- Use bins 0 through duration minus 1, excluding warmup and tail. The
  denominator for throughput is the planned measurement duration.
  `pod_ops_s` describes per-Pod means over that window. `aggregate_ops_s`
  describes the total successful opens in each second. Within-trial
  percentiles use nearest ranks. A generator timestamp belongs to the
  bin of call start even when the call returns in the next bin.
- Subtract counter readings at boundaries 0 and duration on each
  worker's own monotonic clock. For event rates, the shortest possible
  span runs from the end of the first counter read to the start of the
  last. The longest span uses the opposite endpoints. The middle rate
  uses the mean span. Rate bounds capture timing uncertainty only.
  `max_boundary_lag_ms` is the maximum interval from the scheduled
  boundary to read completion. Preserve both the live counter residual
  (generated minus emitted minus dropped) and the residual across the
  outer samples, including warmup and tail. Review nonzero residuals
  against the per-CPU records. Summing absolute residuals prevents
  cancellation across workers. Node-wide events include other activity.
- Agent CPU uses cgroup usage in microseconds. Node CPU uses the first
  eight tick fields in /proc/stat excluding idle and I/O wait from
  busy ticks. CPU in cores is CPU time divided by measured wall time.
  Node CPU includes the agent, so these two estimates overlap. The agent
  memory series uses memory.current. Node memory uses MemTotal minus
  MemAvailable. Memory summaries use one reading per measured second.
- Agent cycles are included by worker-local completion time in the
  half-open measurement window. API calls per cycle are counted over
  those cycles. Review `workers_with_cycle_brackets` against `workers`
  and inspect first and last cycle gaps when coverage is incomplete.
  A long reconciliation can straddle a window boundary.
- For two-worker trials, report the separate worker results under
  `a_` and `b_`. Sum worker rates and CPU usage. Pool cycle observations
  within a trial. Memory peaks are maxima over sums in matching relative
  time bins. Cross-host simultaneity requires the separate clock checks.

## Issuer controls

`decisions.issue` uses the Python cryptography library and the same
ordered CPU payload fields as the Go fixture issuer. The operator verifies
the signed request. The controller must check the scheduler public key
against the enrolled pin, retain the token privately and publish only
its digest. Use a distinct Pod name across all namespaces. The signed
metadata identifies a laboratory fixture. There is no model attestation.
One unused exec path changes with the signed version. The runner receives
the same file access throughout. File default allow accommodates the
runtime's startup operations, so the file entries measure rule costs
without demonstrating an exclusive file allowlist.

## Pilot receipts and activation

`evidence.assess(folder, active_names)` takes the generator names returned
by `summary.resources`. It reads `slot.json` and the decompressed
`pilot.jsonl` stream, writes `uid.csv` and `events.csv`, and returns both
the trial metrics and the subset of active names with a verified signed
report. Replaying a closed trial requires byte-identical CSV files if
these already exist.

An active Pod has successful generator activity in every measured second,
the planned node and image, the same running and ready probe container
and UID throughout the observed window, no restarts and an applied initial
policy observed by the start with no observed revocation in the window.
Newer generations are evaluated independently. A version is counted as
applied when the pilot sees the exact decision binding, requested rules,
policy hash and a verified active policy with EnforcementReady, a matching
applied generation, worker and reported cgroups. A delayed or missed update
does not imply that a previously active policy ceased enforcing. The
receipt sequence alone cannot exclude a gap between observations.

Report coverage uses the half-open pilot receipt window. Match each report
resource version to its verifier output. The signed subset requires a
passing signature check and matching UID, node, policy generation, hashes
and reported cgroup. The valid subset additionally requires the full
verifier result, and the compliant subset also requires
`authorized_and_compliant`. These counts use at least one such report
per active Pod. Per-revision results remain visible, including rejections.
Missing verdicts and policy mismatches require separate investigation.

The update table distinguishes scheduled, attempted and accepted requests,
versions seen in policy specifications, observed applied versions and
versions with a verified signed receipt. A missed version means no matching
application was seen by collection close. The applied rate includes only
updates submitted and confirmed in the measurement window. A late
confirmation remains in the total applied count.

Every reported receipt delay starts at the pilot's request for the
corresponding decision version. Activation ends at the first matching
applied-policy receipt. Publication ends at the first matching signed
report receipt, including any report-cycle wait, API processing and watch
delivery. These delays are observed pilot-clock durations. For the actual
remote event, `events.csv` gives the conservative causal interval from
zero to the receipt delay. The API acknowledgement is recorded separately
because it can follow the relevant effect. The worker's activation mark
uses CLOCK_MONOTONIC in this build via `startupMonoNs` in
[s-r.patch](agent/s-r.patch). This corrects the preliminary description
of the unpatched agent. The worker and pilot have different time origins.
Their timestamps cannot be subtracted directly. Adjacent offset intervals in the CSV
describe those two calibration instants only. They are never extrapolated
to tighten the causal bounds. Appraisal delay runs from report receipt
to verifier completion, including queueing.

Run the analysis and private issuer controls with synthetic inputs using
`python3 -B -m unittest test_e9_stats test_decisions test_summary test_evidence`.
