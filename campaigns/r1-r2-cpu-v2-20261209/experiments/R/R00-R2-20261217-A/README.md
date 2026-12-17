# RuntimeGuard R · R00-R2-20261217-A

[Protocol](../../../protocol/R00-R2-20261217-A/README.md) · [Amendment 1 (48 slots)](../../../protocol/R00-R2-20261217-A/AMENDMENT-1.md) · [Roster](../../../protocol/R00-R2-20261217-A/slots.csv) · [Calibration slots](../../../protocol/R00-R2-20261217-A/pilot.csv) · [Conditions](../../../protocol/R00-R2-20261217-A/conditions.json) · [Report](report/table.md) · [Independent review](../../../review/R/R-REVIEW-20261217-A/README.md)

Acquisition of the revocation-latency series (R2.2 case 1, R2.11, R1.3 R1-R4). One slot is one fresh Pod authorised by a signed decision, probed every
500 ms for 120 s, whose decision is deleted at the 60th second. The protocol fixes the question, the measurement chain and the classification of every slot
before any formal slot.

**Status: complete at 48 slots (4 blocks), reduced from the 240 planned by Amendment 1.** 12 calibration slots (never counted) and 48 formal slots
R-001..R-048 were run, 4 per agent version and condition. All 48 are evaluable; none is non evaluable, suspended or an anomaly; no retry was needed and no
hold occurred. Blocks B-05 to B-20 were **not performed**; no data of them exists.

## The reduction, in one paragraph

On 17 December 2026, because of time constraints, the author reduced the series from 240 slots in 20 blocks to the first 4 blocks (48 slots). Everything already
acquired was kept, the protocol, the order and every measurement are unchanged, the fifth block was never started (the controller closed the segment at the
end of block 4 on an operator stop request), and the results are descriptive: four slots per arm and condition do not support an estimate of a population.
See [Amendment 1](../../../protocol/R00-R2-20261217-A/AMENDMENT-1.md) (sha256 `ee5a59449f118678417fe3069c966fc4582638b18344f1727da4ee05dcf3058a`;
the frozen protocol README and its `SHA256SUMS` are not modified).

## What was observed (descriptive, 4 slots per arm and condition)

Delays are intervals [lower, upper] in milliseconds on the pilot clock, counted from the request. The [report](report/table.md) gives the median of each bound and the
minimum and maximum over the four slots, and [slots.csv](report/slots.csv) lists every slot. The ranges below run from the smallest lower bound to the largest upper
bound over the eight slots of a condition (both arms).

* **Revocation took effect in 48 of 48 slots.** In each, a first connection attempt was refused with `EPERM` after the request and every later attempt of the window was
  refused too (110 to 120 refused attempts per slot); no attempt succeeded after a refusal.
* **Agent observation of the deletion** (the agent's own record of seeing it): polling at 0.5 s, 0.13 to 0.50 s; at 1 s, 0.03 to 0.37 s; at 2 s, 0.50 to 1.61 s; at 5 s,
  0.15 to 0.38 s; at 10 s, 5.14 to 5.41 s; **watch with a 10 s fallback, 7 to 67 ms**. The lower bound of every observation is below its polling interval; in one slot
  (R-013, polling at 0.5 s) the upper bound is 504.6 ms, 4.6 ms above the interval, which is within the width of the clock bracket.
* **Baseline against revision**: indistinguishable at this resolution. The revision-minus-baseline differences of the interval midpoints, block by block, change sign inside
  every polling condition ([pairs.csv](report/pairs.csv), [contrasts.csv](report/contrasts.csv)). This does not show equality; it shows no consistent difference in four blocks.
* **First refused attempt**: 0.45 to 1.01 s at 0.5 s polling, 0.23 to 0.50 s at 1 s, 0.65 to 2.00 s at 2 s, 0.44 to 0.50 s at 5 s and with watch, 5.43 to 5.52 s at 10 s.
  The probe cadence is 500 ms, which sets the resolution of this indicator.
* **First revoked signed evidence acknowledged by the API server**: 15.1 to 24.1 s after the request in every condition. The agent signs a report every 30 s in every
  condition, so this delay follows the report cycle, not the polling interval. Its external verification followed in every slot (at most 24.3 s) with a valid signature; the report is
  `authorized_and_compliant: false`, as expected for revoked evidence ([figure](report/figures/r-evidence.png)).
* **Watch with a fallback against polling at 10 s**: about 34 ms against about 5.3 s in both arms (medians of the interval midpoints).

[![Observation](report/figures/r-observation.png)](report/figures/r-observation.png)

## Anomalies and limits to keep in mind

1. **No incident.** No non-evaluable slot, no retry, no hold, no anomaly; every slot passed its cleanup checks (no residual rule, no Pod left); all four virtual machines were
   confirmed deallocated at the end (`status.json`, `power.json`). Interval widths (request plus clock brackets) are 2.8 to 52.3 ms; the audit refuses a worker instant whose
   clock bracket exceeds 50 ms.
2. **The phase of the polling clock is set by the slot timeline, not drawn at random.** The agent is reconfigured before every slot whose condition differs from the running
   one and the request is issued at a fixed offset after the Pod starts, so the position of the request inside a polling cycle is nearly the same from one slot of a condition
   to the next. The values above therefore show the delay at that phase and its bound (the polling interval), **not the distribution of the delay for a request at a random
   instant**. This is why, for example, polling at 5 s shows about 0.25 s and polling at 10 s about 5.3 s. The bound is a property of the polling interval; the position inside it
   is a property of this design.
3. **Four slots per cell.** No mean with an error bar, no confidence interval, no bootstrap and no test is computed, and nothing is said about other versions, loads or hosts.
4. **The frozen audit pairs the evidence wrongly.** `report_after`, `verdict_after` and `T-after.json` in each `result.json` are the first entry of a list that also holds old
   reports, not the first report that shows the revocation; they are superseded and not used. The first revoked report, its acknowledgement by the API server and its external
   verification are derived again offline from the raw archive (`evidence.jsonl`, `verdicts.jsonl`, the `R publication` lines of `agent.log`) by [report/rderive.py](report/rderive.py),
   and derived separately by the independent review, which compares both. The raw archives and `result.json` are unchanged.
5. **Development session.** The executor was developed and exercised on the same machines on 17 December 2026 from 09:25 to 10:09 UTC on a separate tree (five defects fixed, see
   the protocol); nothing of it is counted or published.

## Files

`ledger.jsonl` (every reserved, sealed and classified event), `records/<slot>/` (sealed raw archives with `SHA256SUMS`), `analysis/<slot>/` (audit output and classification),
`calibration/` (the 12 calibration slots), `report/` (analysis scripts, tables, figures). Code: `rexec.py`, `raudit.py`, `rclass.py`, `rderive.py` and the modules they import; the
frozen file list is in [checks/generated.json](../../../protocol/R00-R2-20261217-A/checks/generated.json) and `freeze.sha256`.
