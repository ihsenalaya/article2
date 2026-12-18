# R2.12 · Reporting the historical scale experiments

[statistics_legacy.py](statistics_legacy.py) reads the 25 formal receipts in [roster order](roster.csv). The caller supplies one accepted attempt per position, after replay and profile checks. A calibration, an incomplete roster, a reused UID, an archive repeated under two attempts or a mismatch in the recomputed counts prevents publication. Calibration and excluded attempts remain in the campaign ledger. This reporting step needs no cluster session.

## Reproduction

Run `python3 -B -m unittest -v test_statistics_legacy` from this directory. The fixtures are synthetic. To reproduce the publication tables, pass the ordered list of dictionaries loaded from verified receipts to `statistics_legacy.write_metrics(receipts, output)`. The destination is an existing directory. The function refuses to replace an output file. It returns deployment, requested Pod, creation and E4 coverage counts.

| Output | Observational unit | Content |
| --- | --- | --- |
| `tables.md` | Study and deployments | Activation delays, failure counts, common execution and report coverage, counter diagnostics |
| `deployments.csv` | One accepted attempt | Trial identifiers, hash, stage totals, clock and profile diagnostics, counter deltas, E4 bounds and appraisals |
| `uids.csv` | One requested name | Outcome and elapsed stage times, worker profile sampling, E4 container lifetimes, report counts and classifications |
| `e4_reports.csv` | One signed report revision | UID, resource version, evidence and policy digests, individual checks, signing bounds and temporal classification |
| `clocks.csv` | One pilot-to-worker clock check | Source and destination boot IDs, offset bounds, exchange count and timing diagnostics |
| `estimates.csv` | One metric per series and requested population | Contributing attempts, raw per-deployment values, sample size, summary statistics and applicable intervals |

Nested fields are JSON. A blank cell denotes an inapplicable or unobserved quantity. Interpret a missing UID with its creation outcome. A zero counter denotes an explicit reading. A missing counter prevents the analysis. The profile sampling flag denotes at least one sampled process for this UID. [The profile](PROFILE.md) and [the lifecycle evidence](WORKER.md) answer distinct questions.

## Estimation

The unit of replication is one deployment. Each E1 population contributes five deployments. The separate five E4 trials contribute their own activation observations. For each stage the denominator is the full requested cohort. A Pod can have a late placement detection after the submission loop has already recorded a placement timeout. Count it once as a timeout with late placement. A failed creation has no UID. The activation mean and median in each deployment use only active policies. If none were detected, that deployment retains its outcomes and contributes no activation delay.

For each type of activation summary, average deployment values with equal weight. The descriptive 95% Student interval for that mean is `mean ± t(0.975, n−1) × sample SD / sqrt(n)`. The critical value at five deployments is 2.776445. The interval assumes independent, approximately normal deployment summaries and describes uncertainty in their mean. With fewer than two observations or zero sample variance, the table states the reason for omitting the interval. Report empirical counts, ranges and proportions directly. Repeated Pods or report revisions within the same deployment do not add independent observations.

## Temporal interpretation

All stage delays use the pilot's monotonic clock. E4 lifecycle, watch-end projection, counter read and signing bounds use worker-local monotonic nanoseconds on the recorded boot. The signed timestamp has whole-second granularity. [The assessment](assess.py) combines clock probes, causal order and the recorded uncertainty allowance to bound its position. The acceptance of those bounds depends on the timing assumptions documented for the campaign. No cross-host interval is calculated by subtracting raw readings from separate clocks.

The hold is half-open. A valid report counts definitely inside only when both inclusive signing bounds lie in the hold. A bound reaching the right endpoint is insufficient. A report that could lie inside is a boundary candidate. A rejected revision remains in the table with its failed checks and never supplies valid coverage. Several failed checks can describe one rejected report.

For each UID, a definite valid report takes precedence over any ambiguous report. A possible report alone contributes only to the upper count. The joint lower count requires both definite execution throughout the hold and a definite valid report for that same UID in the hold. Its upper count includes a UID only if neither requirement is ruled out. These are identification bounds for the observed sample. They are distinct from statistical confidence intervals. The numerator and denominator of `joint_per_running` both use definite execution. An empty denominator gives an undefined ratio.

The full trial and the 40 s hold have separate node-wide counter reads. Their intervals overlap. Their deltas must never be added together. The reported residual is generated minus emitted minus dropped, with the original sign retained. The counters may include background activity. They cannot establish that an individual sleeping container ran continuously.
