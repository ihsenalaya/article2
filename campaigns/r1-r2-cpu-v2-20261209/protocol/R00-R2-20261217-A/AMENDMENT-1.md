# Amendment 1 · Series R00-R2-20261217-A reduced from 240 to 48 slots

Applies to the series `R00-R2-20261217-A` only. It does not alter any other experiment. The frozen protocol README and its `SHA256SUMS` are left as published; this file supersedes their slot count and is the only change.

## Decision

The author decided on 17 December 2026, at about 11:50 UTC, to cut the campaign from 240 to 48 slots **because of time constraints**. At that moment block B-01 (R-001 to R-012) was complete with 12 of 12 slots evaluable and block B-02 was running (R-022 reserved). No slot was non-evaluable and no hold had occurred. The decision was not taken because of a result: partial tables of the first slots had been computed before it, only to test the analysis scripts, and they played no part in it.

## What stays

* The series, its frozen code (freeze commit `cd67b85e`), its frozen order in `slots.csv` and its seed. Positions R-001 to R-048, the blocks B-01 to B-04, are executed as listed in `slots.csv`.
* Every measurement defined in the protocol: 241 grid attempts every 500 ms, revocation at attempt 120, four-timestamp clock exchanges, the receiver witness, the stage records and the signed-evidence record.
* The classification (`rclass.py`), the block rule (a block with more than 20 % non-evaluable slots is inconclusive and repeated once) and the single automatic retry of a non-evaluable slot (`-r2`). Both tries of a retried position are kept; the final try is the one reported.
* Every slot already acquired. Nothing is removed or replaced.

## What changes

| | Planned | Retained |
|---|---|---|
| Blocks | 20 (B-01 to B-20) | 4 (B-01 to B-04) |
| Slots | 240 (R-001 to R-240) | 48 (R-001 to R-048) |
| Per arm and condition | 20 | 4 |

Each of the 12 combinations (2 arms: baseline and revision; 6 conditions: polling at 0.5, 1, 2, 5 and 10 s, and watch with a 10 s fallback) has four slots, one per block, so the retained design is balanced: 24 baseline and 24 revision slots.

Blocks B-05 to B-20 (R-049 to R-240) were **not performed**. They are not failures and not exclusions. They are absent from every count, table and figure. A single reservation of the bench covered B-01 to B-04, so the retained series is one segment.

## How the series was stopped

The controller checks for an operator stop request before it starts each block. A request bound to the reservation was written automatically when the first slot of block B-04 (R-037) was reserved, so the controller closed the segment after B-04 and never started block B-05. The controller recorded the closure in `segment-stop.json` (reason: operator requested boundary). The record is `segment-stop.json` (written 2026-12-17 13:05:34 UTC after block B-04; 4 finished blocks; reason: operator requested boundary; ledger digest inside). **No data of block B-05 exists**: `records/` ends at R-048, the ledger holds 48 `reserved`, 48 `sealed` and 48 `classified` events and none for R-049 or later, and nothing was acquired and set apart.

## How the results must be read

Four slots per arm and condition support a **description** of what was observed, not an estimate of a population. Accordingly:

* Every slot is shown. Summaries give the minimum, median and maximum of each bound of the intervals, never a mean with an error bar.
* Baseline against revision is compared inside a block on interval midpoints; the four differences of a condition are listed, with the number of blocks in which the two intervals are disjoint. No confidence interval, no bootstrap and no test is computed, and no statement is made about other versions, other loads or other hosts.
* The 20 repetitions per condition that the protocol planned would have supported bootstrap intervals on the differences. With four they would be misleading, so they are not given.

## Offline correction of the evidence pairing

The frozen audit of each slot stores `report_after` and `verdict_after` in `result.json`. These fields are not the first signed report that shows the revocation: the audit takes the first entry of the `later` list, which is an old report with sequence 1, and that list also contains reports issued before the revocation. They are therefore **superseded and must not be used**. The report published after the revocation, its acknowledgement by the API server and its external verification are derived again, offline, from the raw archive of every slot (`evidence.jsonl`, `verdicts.jsonl`, and the `R publication` lines of `agent.log`): the first report with `authorizationState` revoked and a signature, bracketed on the pilot clock through the clock exchanges. The raw archives and `result.json` are unchanged. The independent review derives the same values separately and compares them with the analysis.
