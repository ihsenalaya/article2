# F4 historical throughput and CPU exclusions for R2.7

All **24 historical trials** retain their measured throughput. The archive accounts for 135,000 attempted executions, 135,000 completions and zero recorded operation errors. The concurrent CPU measurements in **18 of 24 trials** are unusable. This reconstruction contains no observations from the proposed two-capacity experiment.

## Historical throughput on a 2-vCPU worker

Each cell gives the arithmetic mean ± sample standard deviation of three trial rates, in completed operations per second. The trial is the unit of replication. Both conditions contributed 12 trials and 67,500 completions each. [The trial table](historical.csv) preserves the unrounded rates.

| Concurrent workers | Attempts per trial | ON (operations/s) | OFF (operations/s) |
| ---: | ---: | ---: | ---: |
| 1 | 1500 | 2163.33 ± 3.68 | 1824.04 ± 3.67 |
| 2 | 3000 | 2945.37 ± 31.56 | 2154.63 ± 88.12 |
| 4 | 6000 | 2987.70 ± 25.22 | 2284.99 ± 51.35 |
| 8 | 12000 | 2981.97 ± 34.01 | 2344.88 ± 16.79 |

The [environment record](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/environment.json) specifies a 2-vCPU worker and audit mode. The [ON sweep](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/run-f4.sh#L19-L33) tracked the Pod's cgroup. The [later OFF sweep](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/run-f4-off.sh#L1-L31) left the cgroup untracked. The agent and its hooks remained installed under [both conditions](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/lib.sh#L1-L14). The two sweeps record different source revisions. Repetition numbers identify trials within each sweep. These descriptive rates cannot isolate a causal effect of tracking or establish an effect of CPU capacity.

In each recorded trial, [one process in one Pod](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/lib.sh#L125-L145) ran `/perf-workload --op=exec --n=1500 --concurrency=C`. Each of the C workers attempted 1,500 executions of [`/bin/true`](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/perf-workload/main.go#L41-L56). Counts describe the 24 saved workload results. The wrapper could retry a workload command when it received no parseable result, and the archive does not enumerate those invocations.

The replay checks that completions plus errors equal 1,500 × C, then checks every archived rate against completions divided by elapsed wall time. The [single-worker calculation](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/perf-workload/main.go#L113-L149) used attempts in its numerator. All six single-worker trials completed every attempt, so the two numerators coincide. The [concurrent calculation](https://github.com/ihsenalaya/article2/blob/v1.0.0/operator/cmd/perf-workload/main.go#L164-L197) used completed operations and one wall interval spanning all workers.

## Why the CPU values were excluded

Each worker sampled process-wide user and system time for the process and its terminated children. The generator summed these deltas across overlapping worker intervals. The same CPU time could therefore contribute to several deltas. The archive contains no information about the multiplicity over time that would recover the unique interval. In particular, worker count cannot serve as a correction factor.

For C = 2, 4 and 8, `cpu_status=excluded_overlapping_intervals` marks a deliberately empty `historical_cpu_seconds` field. **The historical 4.35 ms per operation estimate and dependent CPU comparisons are withdrawn.** For C = 1, `historical_single_worker` retains the six original CPU totals within their historical scope. A new measurement needs one process-and-children interval per trial across all concurrency levels.

## Provenance and offline replay

The local tag [v1.0.0](https://github.com/ihsenalaya/article2/tree/v1.0.0) resolves to [`bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`](https://github.com/ihsenalaya/article2/commit/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4). The replay reads both raw Git objects directly and verifies their blob identifiers. It preserves the recorded `git_commit` of each trial separately from the archive commit. Tagged scripts document the workload and accounting method. These records alone cannot identify the exact binary used in every trial.

| Archive | Git blob | Trial-level `git_commit` |
| --- | --- | --- |
| [ON, lines 1–12](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/raw/f4-rate-curve.jsonl#L1-L12) | `863cb4d870526ad1d730acfc39be45a1ac5c2c60` | `63f7cadf07afce38e34a8b2446627026234590c7` |
| [OFF, lines 1–12](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/raw/f4-rate-curve-off.jsonl#L1-L12) | `b165d197ce0b1baaf05f28ad9be5801c2bd00252` | `e0109d09e9d57a1549938bd61f2a23a24bc468bd` |

Each CSV row includes the raw path, one-based line number, Git blob and run ID. The ON archive has no `condition` key. The OFF archive explicitly sets it to `off`. The three evidence counters are recorded only for ON. Blank OFF counters indicate that the archive supplied no observation.

From this directory, with Python 3 and the tag and blobs present locally, run the following read-only checks.

```sh
python -B f4_history.py
python -B -m unittest -v test_f4_history
```

To regenerate only [historical.csv](historical.csv), run `python -B f4_history.py --write`. The script disables Git lazy fetching and requires no cluster connection.
