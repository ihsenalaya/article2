# LEGACY timing and uncertainty

The primary E1 delays use only the pilot's monotonic clock. E4 fixes a
40-second window on worker A. Combining worker observations with pilot
receipts requires an interval for each event. This note describes the
[assessment](assess.py), including its assumptions and how to read a
closed attempt's `result.json`. All bounds below use integer nanoseconds
unless specified. Event bounds are inclusive. Windows are half-open.

## What each host measures

| Observation | Clock and interpretation |
|---|---|
| Creation, assignment, decision, Running, Ready and activation | Pilot `CLOCK_MONOTONIC` in one boot. Each latency starts at the Pod creation request. The polling endpoints use actual list receipts. |
| Freeze F | Pilot monotonic time of convergence or timeout. A later journal write can carry a different timestamp. Use `freeze.freeze_ns`. |
| Fixed interval [L, R) | Worker `CLOCK_MONOTONIC` in one boot. The worker plans L 250 ms ahead after its first endpoint and counter read. R equals L plus exactly 40 s. |
| Signature | The signed `issuedAt` records a whole Unix second on the worker. The pilot observes the resulting revision at `report.mono_ns`. Verification runs later. |
| Counter deltas | Worker-local reads with explicit brackets. The E4 read pair spans at least [L, R). The broader process watch has its own pair. |

The [pilot](PILOT.md) targets a 500 ms polling cadence. Detection can lag
the underlying transition by scheduling and API delays. The recorded
monotonic difference measures the delay until observation. A nominal tick
does not bound that lag. The [worker](WORKER.md) records application
process identity separately. An activation receipt or a signature cannot
establish continuous execution. E1 inclusion is independent of reports.

## Clock evidence and the two uses of 50 ms

The pilot uses the [private probe](probe_private_clocks.py) on the Azure
private network. Each burst requests 24 exchanges. The archive retains
timeouts and raw readings in `clocks/LABEL.json`, alongside the summary
and selected anchor. For an observed exchange let a and d denote the
pilot's send and receive readings and b and c the worker's receive and
send readings, respectively. All four are monotonic.

1. [Replay](replay_private_clocks.py) selects the narrowest usable
   worker-minus-pilot offset bracket `[c − d, b − a]` in each burst.
   [Anchor validation](clocks_legacy.py) checks identities, boot IDs,
   synchronization status and the archived summary. The selected width
   must be at most **50 ms**. This width concerns a sampled exchange.
2. For E4, the assessment adds a **50 ms margin on each side** of the
   range across selected brackets. Call the resulting interval [A, B].
   A second range [U, V] describes worker realtime minus worker monotonic
   time. Each local reading brackets realtime between two monotonic
   readings, giving `[realtime − last, realtime − first]`. Sources are
   the worker's `ready`, `planned`, `held` and `closed` records and each
   probe's worker identity clock pair. The combined observed width V − U
   must be strictly below 50 ms. The signature calculation allows another
   50 ms above V when bounding the earliest possible issue time.

The first limit is an acceptance test. The additional margins are
assumptions about unobserved variation. Between measurements, the method
assumes the monotonic offset stays within [A, B] and the worker's realtime
offset stays below V plus the margin. Sample widths, synchronization flags
and the wall-clock range cannot rule out every unsampled step or transient.
These are conditional bounds. They provide no probability of coverage.
The algorithm imposes no symmetric-delay or linear-interpolation model.

Inspect `metrics.clocks` for `label`, `observed`, `pilot_window_ns` and
`width_ns`. Verify before, during and after coverage using actual packet
times. A `load` burst can finish after the observation closes. To check for
worker-local coverage during the fixed window, inspect b and c in each
observed exchange against L and R. A phase label alone is insufficient.

## Mapping an event and the freeze

Let P(x) be the interval of possible worker times for a pilot time x.
Start with `[x + A, x + B]`. Tighten the lower endpoint with every c
whose d is strictly earlier than x. Tighten the upper endpoint with
every b whose a is strictly later than x. Use all observed exchanges,
including those that did not supply the narrowest bracket. These two
ordering constraints follow from packet causality. Strict comparisons
avoid resolving ties at clock resolution. An empty intersection fails
the assessment.

For `P(F) = [f0, f1]`, the elapsed interval from freeze to L is
`[max(0, L − f1), L − f0]`. Read it in
`metrics.watch.freeze_to_window_ns`. The lower limit also uses the fact
that the worker hold was requested after the freeze. Check that the
interval is ordered and that the freeze can precede the worker plan.
The elapsed interval includes the controller exchange, endpoint scan,
counter read and planned lead time.

## Report coverage and the end of observation

The first worker inventory is empty. The controller waits for the worker
to become ready, then the pilot opens the watches before issuing creation
requests. The attempt's fresh Pod UIDs therefore cannot have reports in
the empty prefix. The worker records `held` after R and before the pilot
records follow-up and receives the final list. Each signed final-list
revision must occur in the watch with the same contents. Each distinct
signed watch revision requires one matching verifier receipt. See
[the verification procedure](LEGACY_VERIFY.md). This reconciliation
depends on successful watch continuation. The final state alone cannot
prove that every intermediate revision was delivered.

The pilot endpoint E is the later of `snapshot.received_ns` and the last
report watch delivery. The worker interval `watch.end_worker_ns` intersects
P(E) with the period from `held.mono_ns` through one nanosecond before the
worker process watch ends. The process watch continues past the pilot's
observation. Its end cannot serve as the report endpoint.

The join uses an outer trial envelope from the worker process watch start
through the **upper** endpoint of `end_worker_ns`, inclusive. It supplies
that envelope as `watch_ns` in [overlap.py](overlap.py). The lower endpoint
marks the earliest possible observation close. Coverage of the full
uncertain tail cannot be claimed. The 40 s interval ends before even that
earliest close. Report membership also depends on the actual receipt in
the same attempt and the matching creation and policy ledger.

## Uncertainty for each signed revision

For a valid revision of Pod u, let q be the pilot creation request
`created.begin_ns` for that UID, s the signed whole Unix second and y
the pilot's receipt time. The resulting `metrics.audit[].signed_ns`
interval has the following endpoints.

- The lower endpoint is the maximum of worker readiness, the lower
  endpoint of P(q) and `s × 1,000,000,000 − V − 50,000,000`.
- The upper endpoint is the minimum of the upper endpoints of P(y) and
  `end_worker_ns`. If y is at or before F, the upper endpoint is also
  capped at the worker's `planned_ns`.

The signed second gives an earliest possible authoring time. Signing can
complete later, so the end of that second alone cannot bound completion.
Receipt provides a causal upper bound. Rejected revisions retain their
digest and failed checks with `signed_ns` null. They supply no valid
signing event for coverage. The verifier's own age checks use its recorded
evaluation second and are separate from this projection.

For each UID, [the overlap rules](OVERLAP.md) count definite coverage when
at least one valid interval `[lo, hi]` satisfies `L ≤ lo` and `hi < R`.
An interval with `hi ≥ L` and `lo < R` supplies possible coverage. A UID
with possible coverage only is indeterminate. An upper endpoint exactly
at R cannot establish definite coverage.

## Reading a result

Check eligibility and the separate deployment receipt before interpreting
any metrics. Divide nanoseconds by one million for milliseconds. Keep
repetitions separate.

- `metrics.watch` gives the guard, offset ranges, freeze delay and endpoint
  uncertainty. `metrics.audit` links each revision to its source lines and
  bounds. `metrics.appraisals` counts revisions.
- `metrics.e4.by_uid` separates execution, verified trial coverage and
  window coverage. `verified_window_indeterminate` counts UIDs still
  ambiguous after considering all their revisions. `running_and_verified_window`
  requires both full-window execution and definite report coverage.
  `positive_window` counts UIDs with a valid in-window revision carrying
  a positive verdict, regardless of the execution classification.
- `metrics.e4.counter_read_bounds_ns` gives the actual measurement bracket.
  Compare `metrics.e4.node_counter_delta` with that bracket. The separate
  `metrics.node_counters` spans the longer process watch. Both measure
  node-wide activity.

### Excluded calibration example

The [first four-Pod result](sessions/20261218T222644Z-solo/pilot-LEGACY-E4-N100-01-26cd5f471024/result.json)
illustrates the distinction between clock precision and event resolution.
The six selected anchor widths ranged from 0.170 to 0.518 ms. The estimated
delay from freeze to L was 533.433–634.068 ms. The four signature
intervals were 517–563 ms wide and all lay inside the 40 s window.
The final `load4` anchor occurred after the pilot's last report observation.

This deployment is **excluded**. It was a pilot and failed the independent
CPU profile check described in the [calibration log](CALIBRATION.md).
Its acquisition status of `ok` establishes no formal eligibility. It
contributes zero repetitions to the registered series.
