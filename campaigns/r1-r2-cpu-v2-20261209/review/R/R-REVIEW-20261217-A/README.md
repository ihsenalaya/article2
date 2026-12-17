# R independent review — revocation latency under polling and watch (R2.2 case 1, R1.3)

This package re-derives every indicator of the R series [R00-R2-20261217-A](../../../experiments/R/R00-R2-20261217-A/README.md) from the raw archive of each slot, without importing any code
of the acquisition, the audit or the classification (`check.py` reads files and the Python standard library only). The series was reduced from 240 to 48 slots by
[Amendment 1](../../../protocol/R00-R2-20261217-A/AMENDMENT-1.md); the review covers the four retained blocks (R-001 to R-048) and lists anything recorded for a later block as out of scope
(there is none).

## What is recomputed for every slot

The integrity of the sealed archive and its ledger events; the 241 grid attempts joined with the external receiver; the request interval; the bracket of every worker instant on the pilot
clock from the four-timestamp exchanges (a bracket wider than 50 ms is a problem for an instant that enters a reported delay); the first refused attempt and the last success; the agent's
observation and revocation stages; and the first signed report that shows the revocation, with its acknowledgement by the API server and its external verification. These are derived again
from `evidence.jsonl`, `verdicts.jsonl` and the `R publication` lines of `agent.log`, because the frozen audit's `report_after` and `verdict_after` fields pair the wrong report (see the
amendment); the checker compares its values with the series' own offline derivation. Delays are intervals [lower, upper] in milliseconds from the request.

## Result

48 of 48 positions evaluable; no non-evaluable try, no suspended try, no retry. Problems found (disagreement with the acquisition, unexplained error): **0**. `check.py --complete`
exits 0 only if every position of the retained blocks ends evaluable. The results are descriptive (four slots per arm and condition); no confidence interval is computed.

| file | content |
|---|---|
| `results/slots.csv` | one row per slot: derived class, outcome, intervals of the observation, revocation end, first refusal, last success, first revoked evidence (published, verified) |
| `results/summary.json` | counts, per-condition summaries, problems (empty), out of scope (empty) |
| `regression.txt` | the 12 synthetic tests of the checker (a wrong class, a missing witness, a wide bracket, an allowed attempt after a refusal, a later block, an incomplete series, ...) |

## Reproduce

From a clean clone of the branch: `python3 -B check.py --complete results` in this folder (about a minute), then compare `results/SHA256SUMS`. The tests: `RTREE=<experiment folder> python3 -B test_check.py`.
