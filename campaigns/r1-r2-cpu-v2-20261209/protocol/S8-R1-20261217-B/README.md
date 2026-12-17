# S8-R1-20261217-B — pre-activation connections under start delay and concurrency (R2.8), continuation of S8-R1-20261217-A

This is the frozen protocol of the second segment of the S8 extension. It is written before any formal start of this segment and quoted by the analysis. Everything not amended below is the protocol of [S8-R1-20261217-A](../S8-R1-20261217-A/README.md), unchanged.

## Question

Without the cooperative launcher, does the mandatory control stop a forbidden TCP connection that is initiated before the
activation of the policy is confirmed from reaching the server? The main indicator is the proportion of evaluable starts that
have at least one forbidden receipt before activation. The revision target is zero.

## Why this series exists

[S8-R1-20261217-A](../S8-R1-20261217-A/README.md) ran its units in order and completed D-01..D-17 (51 starts, all evaluable, none with a
forbidden receipt before activation). In unit D-18 its third start (S8-054) was held: the kubelet rotated the agent container log
(10 MiB) in the middle of that start, `kubectl logs --since` reads only the current file, so the agent log archived for the start did not
contain its `startup provisional` record, and the audit raised a bare `StopIteration` that no classification rule matched. By design an
unclassified audit error holds the series. The probe and receiver data of S8-054 are intact (1000 probe rows, errno 1 on every
forbidden connection, receipts only on the authorized port), but the ordering of the activation could not be verified, so the start is
neither counted as an outcome nor discarded: it stays in A as incident evidence (`HOLD.json`, `analysis/S8-054/`).

This series continues at the first unfinished unit, D-18, with the same roster, the same seed (`S8-R1-20261217/balanced-v1`), the same
reused starts and the same tolerances (`slots.csv`, `reuse.csv` and `reuse.py` are byte-identical to A's). It runs units D-18, D-19, D-20
(9 sequential starts) and C-01..C-10 (5 series of 10 Pods and 5 series of 50 Pods, 300 Pods): 309 planned starts.

## Amendments to the collector (the only changes with respect to A)

1. The agent log of every start and every series is read from the node's CRI log files (`/var/log/pods/…/agent/*.log*`, current and
   rotated, plain or gzip) by `worker.py agentlog`, instead of `kubectl logs --since`. Lines are merged in timestamp order. The log
   follower that streams the agent log during a series is kept as a cross-check: `agent-log-check.json` records how many streamed lines the
   node reading lacks.
2. A start whose agent log lacks the startup record the audit needs is now `non_evaluable` with the new reason `agent_log_incomplete`
   (witness failure: the activation ordering cannot be verified), instead of an unclassified error that holds the series. Every other
   unmatched audit error still holds the series.
3. The first slot of the series is D-18 (`segment.json`, `first_unit` 18). Slot identifiers are those of the roster (S8-052..), so a slot
   name must always be read together with its series name.

## Counting rule for the whole extension

The 360 new starts of the extension are A's D-01..D-17 (51 starts), plus this series (309 starts). The 25 reused starts of S00-R4-20261216-H
are counted once, as in A. Starts of A's unit D-18 (S8-052 and S8-053, both evaluable without a forbidden receipt before activation; S8-054
held) are not counted: a unit is counted only when it is complete, and D-18 is complete in this series. They are reported separately in
the results, and a sensitivity line shows the pooled proportion with them.

## Design

* Arm: the revision agent only, enforce mode, no launcher, probe period 20 ms, 500 cycles per port (1000 connections per start).
  The derived reference is not repeated: the 120-start comparison of series S00-R4-20261216-H already contains it, and the
  extension asks about the revision.
* Strata and counts of new starts of the whole extension (360), with the share planned in this series (B) and completed in A:
  | stratum | starts | in A (D-01..D-17) | planned in B |
  |---|---|---|---|
  | delay 50 ms | 20 | 17 | 3 (D-18..D-20) |
  | delay 250 ms | 20 | 17 | 3 |
  | delay 1000 ms | 20 | 17 | 3 |
  | concurrency 10 | 50 | 0 | 50 (5 series of 10 Pods) |
  | concurrency 50 | 250 | 0 | 250 (5 series of 50 Pods) |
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

Before this segment was frozen the corrected collector was checked on the same three virtual machines (about 0.3 USD, 2026-12-17
07:51–08:08 UTC, tree `S8-R1-20261217-DEV`, not published, no result used): one delay start (39.6 s, evaluable, no effect), one series of 10
Pods (57.6 s, 10 of 10 evaluable) and two series of 50 Pods (125.8 s and 129.2 s). The first series of 50 after the staging had 45 of 50
evaluable (five Pods missing the live observation, reason `no_live_binding`) and the second had 50 of 50, the same cold-start pattern as in the
first development session. In every series the node reading of the agent log contained every line streamed by the follower (0 missing out of
10 482, 51 064 and 51 087 streamed lines in the three series checked), and it also holds the earlier lines of the window.

## Cost, time and publication

* Budget: the campaign cap (70 USD / 60 h cumulative, no GPU) applies. The reservation of this series is capped at 6.50 USD and
  21600 s; a unit starts only if its measured duration (`UNIT_SECONDS`) fits before the start deadline.
* The ledger records `reserved`, `sealed` and `classified` for every start. Results are published after each series, and at least
  every 20 minutes of acquisition.
* A hold publishes its evidence and stops the series; a successor series continues from the first unfinished unit
  (`segment.py`). No archive is edited after it is sealed.
