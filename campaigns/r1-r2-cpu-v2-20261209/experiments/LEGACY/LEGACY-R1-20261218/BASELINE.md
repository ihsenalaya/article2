# Historical E1 and E4 observations for R2.12

The original records establish that each E4 repetition produced reports for 100 distinct Pod UIDs. They leave the number of application containers running simultaneously **unknown**. This analysis uses the submitted manuscript's E1 and E4 experiments. It contains no observations from E9 or from a new deployment.

## E1 · Assignment and policy activation

The three repetitions at each of 1, 10 and 50 Pods reached the requested number of active policies. At 100 Pods, the first repetition retained a partial result. The generator detected an assignment for each of the 100 Pods, including 15 for which its decision submission path had already failed.

| Repetition at 100 Pods | Assignments observed | Failures before decision | Active policies | Mean detection delay among active policies (s) |
|---|---:|---:|---:|---:|
| 1 | 100 | 15 | 85 | 20.244 |
| 2 | 100 | 0 | 100 | 32.871 |
| 3 | 100 | 0 | 100 | 20.136 |

The [generator](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/scale-generator/main.go#L186-L216) polled for node assignment and for a policy marked `active` with `EnforcementReadyAt` set. The delay runs from the Pod request to the first such policy observation. Kubernetes readiness and the start of container execution were unobserved. These are differences between archived Unix timestamps. Reporting their means preserves the original definition and conveys no independent timing qualification.

For the 15 records marked `failed: pod never scheduled`, the monitoring loop recorded assignment 33.0003–33.0005 s after submission. The [submission path](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/scale-generator/main.go#L319-L339) stopped after 120 unsuccessful checks with 250 ms waits. The generator classified these as failures before decision submission, distinct from its `timed_out` category. The [exclusion log](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/scale/exclusions.md#L56-L74) records a scheduler message of `Too many pods`. The [worker's 110 slots](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/scale/environment.json) included system Pods. Residual Pods from a previous repetition remain a possible explanation.

## E4 · Report coverage and recorded activity

| Repetition | Assigned | Active policies | Reports | Distinct reported Pod UIDs | Reports with positive behavior counts | Recorded events |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 100 | 100 | 100 | 100 | 1 | 17 |
| 2 | 100 | 100 | 100 | 100 | 3 | 210 |
| 3 | 100 | 100 | 100 | 100 | 1 | 115 |

For each snapshot the replay selects the exact run prefix, matches all generator names to evidence names and targets, checks decision identifiers and counts distinct `status.podUID` values. The generator records omit Pod UIDs, so the UID counts come solely from the reports. Each selected object declares `evidenceMode=simulated` and contains Ed25519 signature metadata. The replay checks the presence of the signature field without cryptographically authenticating the reports.

Recorded events sum the counters present in `status.behavior` in the selected snapshot. The application executed `sleep 3600`. A sleeping process can remain alive without generating further monitored events. No common execution interval can be reconstructed from these snapshots.

**Event loss is unknown.** All 300 reports omit both `dropCount` and `eventsDroppedSinceLastEvidence`. The [historical extraction script](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/scale/scripts/run-e4.sh#L83-L90) supplied a default zero for missing fields. The final two columns of [baseline.csv](baseline.csv) count reports with explicit readings, including measured zeros. A zero in either column means that no reading was available. Blank cells indicate an inapplicable measurement.

## Offline reproduction

Run the following commands in this directory with Python 3 and Git. The local tag `v1.0.0` must resolve to commit `bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`. The replay reads the [tagged archive](https://github.com/ihsenalaya/article2/tree/v1.0.0/artifacts/experiments/scale/raw) directly from Git objects. It uses two run indexes, 15 generator files and three evidence snapshots, and checks the reconstructed counts against the indexes. The first command checks the published table. Use `python -B history.py --write` to regenerate it.

```sh
python -B history.py
python -B history_checks.py -v
```
