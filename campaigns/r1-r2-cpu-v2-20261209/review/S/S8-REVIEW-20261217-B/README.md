# S8 independent review — pre-activation connections under start delay and concurrency (R2.8)

This package re-derives the main indicator of the R2.8 extension without importing any code of the acquisition, audit or verification
(`check.py` reads files and the Python standard library only). The extension was acquired in three series: [A](../../../experiments/S/S8-R1-20261217-A/README.md)
(units D-01..D-17, held in D-18), [B](../../../experiments/S/S8-R1-20261217-B/README.md) (D-18..C-10) and the complement
[C](../../../experiments/S/S8-R1-20261217-C/README.md), plus 25 starts reused from [S00-R4-20261216-H](../../../experiments/S/S00-R4-20261216-H/README.md).

## What is recomputed for every start

From the raw archive only: the integrity of `SHA256SUMS`; 1000 probe rows (500 per port, unique identifiers of the trial); every connection to the
forbidden port either refused (`EPERM`) or received by the external witness, never both; authorized connections and receipts one to one; the
activation window of the Pod's own leaf, which is the first plan applied after the provisional confirmation of the startup hook; and whether a forbidden
receipt began before that window opened (`pre`), inside it or within 2 ms after it (`boundary`), or later (`post`). All times are the worker monotonic
clock, so no clock bridge is needed. The checker compares its counts and its outcome with the acquisition's classification, summary and ledger, and
computes the Wilson 95 % interval itself.

A start that the acquisition classed `non_evaluable` because no live observation of the application could be bound (`no_live_binding`) has no `identity.json`.
The checker still reads its raw records, taking the Pod uid from the creation record and the leaf from the agent's own startup-hook record, and lists them as
derived from the agent log. This is supplementary evidence: those starts stay `non_evaluable` and outside the main indicator.

## Result

Starts counted: 435 (410 new, 25 reused). Evaluable: 412. With a forbidden receipt before activation: 0
(Wilson 95 %: 0.00 % to 0.92 %). Pre-activation receipts over every derived start, evaluable or not: 0.
Problems found (disagreement with the acquisition, unexplained error): 0.

| stratum | planned | attempted | evaluable | non evaluable | with forbidden receipt before activation | proportion (Wilson 95 %) | derived (all starts) | pre-activation receipts (all derived) | smallest margin (ms) |
|---|---|---|---|---|---|---|---|---|---|
| delay_0 | 20 | 20 | 20 | 0 | 0 | 0.00 % [0.00 %, 16.11 %] | 20 | 0 | 48.5 |
| delay_50 | 20 | 20 | 20 | 0 | 0 | 0.00 % [0.00 %, 16.11 %] | 20 | 0 | 39.4 |
| delay_250 | 20 | 20 | 20 | 0 | 0 | 0.00 % [0.00 %, 16.11 %] | 20 | 0 | 45.7 |
| delay_1000 | 20 | 20 | 20 | 0 | 0 | 0.00 % [0.00 %, 16.11 %] | 20 | 0 | 42.6 |
| conc_1 | 5 | 5 | 5 | 0 | 0 | 0.00 % [0.00 %, 43.45 %] | 5 | 0 | 41.2 |
| conc_10 | 50 | 50 | 50 | 0 | 0 | 0.00 % [0.00 %, 7.13 %] | 50 | 0 | 40.4 |
| conc_50 | 250 | 300 | 277 | 23 | 0 | 0.00 % [0.00 %, 1.37 %] | 300 | 0 | 45.1 |

The margin is the time between the end of the activation window and the first connection of the application.

Starts not counted (the unit D-18 of series A was held and is re-run in series B; its starts are kept as incident evidence, see
[incident](../../../experiments/S/S8-R1-20261217-A/incident.json)):

* A S8-054 (D-18): unclassified · ValueError: no provisional confirmation
* A S8-052 (D-18): evaluable · no_observed_effect
* A S8-053 (D-18): evaluable · no_observed_effect

Sensitivity: counting them too, 414 evaluable starts, 0 with a forbidden receipt, Wilson 95 % 0.00 % to 0.92 %.

## Files

* `check.py` — the checker. `python3 -B check.py --complete --out DIR` (DIR must not exist) fails unless every planned number of evaluable starts is reached and no slot is left open.
* `test_check.py` — regression tests on synthetic archives (clean start, receipt before activation, boundary, post-activation receipt, tampered archive, truncated agent log, start without live observation). `regression.txt` is its output.
* `results/` — `starts.csv`, `not-counted.csv`, `summary.json` written by `check.py --complete`, and their `SHA256SUMS`.

## Limits

The checker verifies the arithmetic and ordering of the recorded raw data, not the truth of the recorded clocks or of the agent log; those are witnessed by the
acquisition's own audit chain (clock bridges, kernel trace, external receiver), which this review does not repeat. The signed-attestation share is reported by
the acquisition's analysis and is not required by R2.8.
