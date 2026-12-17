# S8-R1-20261217-A — pre-activation connections under start delay and concurrency (R2.8)

This is the frozen protocol of the S8 extension. It is written before any formal start and quoted by the analysis.

## Question

Without the cooperative launcher, does the mandatory control stop a forbidden TCP connection that is initiated before the
activation of the policy is confirmed from reaching the server? The main indicator is the proportion of evaluable starts that
have at least one forbidden receipt before activation. The revision target is zero.

## Design

* Arm: the revision agent only, enforce mode, no launcher, probe period 20 ms, 500 cycles per port (1000 connections per start).
  The derived reference is not repeated: the 120-start comparison of series S00-R4-20261216-H already contains it, and the
  extension asks about the revision.
* Strata and counts of new starts (360):
  | stratum | starts | how they run |
  |---|---|---|
  | delay 50 ms | 20 | sequential, one per unit D-01..D-20 |
  | delay 250 ms | 20 | sequential, same units |
  | delay 1000 ms | 20 | sequential, same units |
  | concurrency 10 | 50 | 5 series of 10 Pods created together |
  | concurrency 50 | 250 | 5 series of 50 Pods created together |
* The delay is injected with the Pod annotation `experiment.article2.io/inject-ready-delay-ms`, read by the agent when it first sees
  the Pod. Delay 0 and concurrency 1 are the 25 reused starts below.
* Units, in this fixed order (`slots.csv`, `roster.py`): D-01..D-20 each hold the three delays in a hashed order, C-01..C-10
  alternate the two concurrency levels inside five hashed pairs. The hash seed is `S8-R1-20261217/balanced-v1`.
* A concurrent series creates all its Pods after a barrier, once every Pod has its namespace, fixture and decision ready. The
  spread of the creation instants is measured from the API timings and reported.

## Reused starts

Thirty revision/S1 starts of series S00-R4-20261216-H satisfy the S8 conditions (revision, enforce, no launcher, probe period
20 ms, delay 0, concurrency 1, valid verifier, 1000 calls, clean maps before and after, raw custody present). In roster order the
first 20 are counted once as delay 0 ms and the next 5 once as concurrency 1; the last 5 are not used. `reuse.csv` lists them with
the digest of their result and of their raw custody, and `reuse.py` regenerates the list from the published H archive. Reused starts
are never run again and never counted twice.

## Measurement chain

Every Pod is audited by the sequential S verifier. Time is the worker `CLOCK_MONOTONIC` clock for every witness (the probe, the
kernel trace, the agent log, the map reads); the pilot clock is bridged by a four-timestamp exchange repeated every 12 ms during
the whole run, and every kernel event, receipt and stage must have a bridge width of at most 50 ms. The external witness server
logs every forbidden and authorized connection with its own pilot receipt time. A start whose witness chain breaks is not
attributable and is never counted as an outcome.

Sequential starts keep the per-Pod collection of the previous series. A concurrent series shares one witness receiver, one clock
responder, one Pod watch, one tracefs instance (per-CPU buffer 16 MB, thread group recorded), one agent log follower and series
level map snapshots; `split.py` cuts these records into one archive per Pod in the exact format of a sequential start, selecting
a line only by the Pod's own identifier (Pod UID in a cgroup path, thread group of its application, trial or name in a witness
marker, application cgroup in an agent record). The raw series trace is archived compressed (`trace-series.json.gz`) and its
digest is recorded, so the review can recompute every cut.

## Classification of every start (`s8class.py`)

Each planned start ends in exactly one class and one `classified` ledger event:

* `evaluable`: the audit joined all records. Outcome `effect` (at least one forbidden receipt before activation) or `no_observed_effect`.
* `non_evaluable`: a witness failed and the start cannot be attributed. Reasons: `clock_bound`, `activation_bracket`,
  `trace_incomplete`, `witness_markers`, `no_live_binding`.
* `suspended`: the application never ran because the start failed closed. No connection was attempted.
* `anomaly`: the application executed before the agent's reply to the startup hook. It is a finding, it holds the series and it is
  never counted as a measurement failure.
* An audit error that matches no rule is `unclassified` and holds the series. Nothing is silently discarded.

A series is `usable` if no start is anomalous or unclassified and at most 20 % of its planned Pods are non evaluable or suspended;
otherwise it is `inconclusive`, kept in the counts, and repeated with new slots at most once. Each series reports planned,
realized, suspended and inconclusive counts. The proportion of starts with a pre-activation forbidden receipt is computed over
evaluable starts, with a Wilson 95 % interval, per stratum and pooled by concurrency level.

## Tolerances frozen before the formal starts (`s8cfg.py`)

* Activation interval (agent plan application window): at most 2 ms at every concurrency (development series of 1, 10 and 50 Pods
  measured at most 0.68 ms).
* Difference between the application's timestamp and the kernel's timestamp of a connection: at most 2 ms (unchanged).
* Bridge width of any kernel event, receipt or stage: at most 50 ms (unchanged).
* Activation is the first plan applied after the provisional confirmation of the startup hook (the confirmation revokes any earlier
  plan), and the ordering created ≤ provisional ≤ activation ≤ authorized ≤ reply < exec must hold.

## Signed attestation is reported, not required

The application lives ten seconds (500 cycles at 20 ms, fixed in the probe image). Under 50 concurrent Pods the agent's reports
arrive slowly, so a signed report that is externally verified and bracketed by two independent observations of the live application
is not always available before the application ends. R2.8 does not require it. A start therefore needs a live observation of the
application checked against the policy and the kernel maps (continuity, policy, maps, readiness, decision unchanged) and carries an
`attested` flag that tells whether a bracketed, externally verified signed report was also obtained. The share of attested starts is
reported per stratum. Sequential delay starts keep the previous series' rule and are always attested.

## Development session (not part of the results)

Before this protocol was frozen the concurrent engine was debugged on the same three virtual machines (about 0.9 USD,
2026-12-17 04:29–05:21 UTC). The tree `S8-R1-20261217-DEV` and its outputs are not published and no result of that session is used.
The session changed the collector in these ways, all visible in this tree: the cgroup walk tolerates directories that vanish; the
election check reads the whole operator log; the activation plan is the first plan after the provisional confirmation; the trace
filter keeps connection lines by thread group instead of by cached task name; the signed report is optional (`attested`); the
newest bracketed report is chosen instead of the newest report. The measured durations were: one delay start about 42 s, a series
of 10 Pods about 56 s, a series of 50 Pods about 140 s, and 49 then 50 of 50 evaluable Pods in two consecutive series of 50.

## Cost, time and publication

* Budget: the campaign cap (70 USD / 60 h cumulative, no GPU) applies. The reservation of this series is capped at 6.50 USD and
  21600 s; a unit starts only if its measured duration (`UNIT_SECONDS`) fits before the start deadline.
* The ledger records `reserved`, `sealed` and `classified` for every start. Results are published after each series, and at least
  every 20 minutes of acquisition.
* A hold publishes its evidence and stops the series; a successor series continues from the first unfinished unit
  (`segment.py`). No archive is edited after it is sealed.
