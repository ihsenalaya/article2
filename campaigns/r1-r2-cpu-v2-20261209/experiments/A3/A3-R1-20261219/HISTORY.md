# Cooperative release in A1, A2 and the original A3

**The retained baseline contains 110 distinct, measured Pod starts.** All 30 A1 starts and all 80 A2 starts have both monotonic endpoints. The original A3 contributes 293 measured margins among 305 starts to the historical comparison only. Its 12 missing observations all belong to the second 50-Pod series. The [original inventory](history/replay/inventory.csv) contains all 415 starts, each with a unique run identifier and Pod UID.

## Evidence and measurement

The input snapshot is [RuntimeGuard v1.0.0](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/experiment-config.json), commit `bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`. The [environment](history/raw/environment.json) and all raw rows identify the acquisition revision as `a74c545a6d9283ecf55fba6e7dace646615ac7c9`. The campaign ran on 13 August 2026 on one worker, `vm-a2-cpucampaign-20260813-worker`, with Kubernetes v1.30.14 in audit mode. All 403 captured launcher records report `simulated` evidence. The [harness](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/scripts/lib.sh#L42-L50) set the cooperative launcher's polling period to 100 ms. Its [default](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/operator/cmd/runtime-guard-launcher/main.go#L74-L85) was 500 ms.

The [agent](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/ebpf-agent/cmd/agent/main.go) recorded policy readiness $t_p$ for the current generation before publishing status. The [launcher](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/operator/cmd/runtime-guard-launcher/main.go#L105-L174) queried that status and checked the current generation and `EnforcementReady` before recording its release decision $t_r$. Both endpoints use the worker's `CLOCK_MONOTONIC_RAW`. The replay matches the policy name, namespace, applied node and generation, subtracts the two integer timestamps for each Pod, then checks the result against the saved margin. A margin $\Delta_{PR}=t_r-t_p$ includes status publication and the time until the launcher observes readiness.

All 403 observed margins were positive. The order follows the cooperative start protocol. These measurements do not identify the first protected application instruction, the time of a kernel denial, or protection without a launcher. The first observed operation $t_c$ is a separate kernel event. The historical table also reports $t_c-t_r$ across distinct clock domains. The replay checks that arithmetic for archival consistency only and excludes it from all release-margin estimates. See the [archived clock definitions](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/timing/timestamp-semantics.md).

## Retained A1 and A2 results

[Raw A1](history/raw/a1-nominal.jsonl) · [Raw A2](history/raw/a2-readiness-stress.jsonl) · [Retained Pod records](history/replay/retained.csv) · [Condition statistics](history/replay/conditions.csv)

| Condition | Measured / started | Median (ms) | P95 (ms) | Maximum (ms) | Above 100 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| A1 nominal | 30 / 30 | 53.82 | 99.07 | 101.83 | 1 |
| A2, 0 ms | 20 / 20 | 53.36 | 99.38 | 101.86 | 1 |
| A2, 50 ms | 20 / 20 | 49.25 | 81.43 | 99.50 | 0 |
| A2, 250 ms | 20 / 20 | 62.42 | 78.92 | 83.29 | 0 |
| A2, 1,000 ms | 20 / 20 | 47.69 | 81.80 | 84.74 | 0 |

The A2 delay preceded the first policy application and shifted the beginning of the margin. The medians did not increase monotonically with the configured delay. The maximum in A2 was 101.858027 ms, which rules out a strict 100 ms upper bound. The fixed polling period precludes estimation of its causal effect. Across the original three experiments, 201 of 403 observed margins exceeded 100 ms, including one in A1, one in A2 and 199 in A3.

## Original A3 results

[Raw A3](history/raw/a3-concurrency.jsonl) · [Series plan](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/scripts/run-a3.sh) · [All 15 series](history/replay/a3-series.csv) · [Historical totals](history/replay/totals.csv)

| Concurrent submissions | Series | Measured / started | Median (ms) | P95 (ms) | Above 100 ms | Above 1 s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5 | 5 / 5 | 35.90 | 75.01 | 0 | 0 |
| 10 | 5 | 50 / 50 | 69.72 | 305.17 | 4 | 0 |
| 50 | 5 | 238 / 250 | 7,739.60 | 25,590.79 | 195 | 187 |

The [187 margins above one second](history/replay/a3-over-1s.csv) at 50 Pods accounted for 78.6% of the 238 observed margins. In all 187 records, the launcher began checking in a later UTC second than the recorded readiness second. The smallest separation between the start of checking and the **beginning of the readiness second** was 1.716425326 s. This comparison accounts for the coarse, whole-second readiness field.

The launcher recorded `gate_started_at` after Kubernetes client initialization, shortly before the first query. Subtracting it from `gate_released_at` on the same wall clock gives a [median of 17.23 ms, P95 of 102.65 ms and maximum of 199.88 ms](history/replay/a3-checks-wall.csv) for these 187 Pods. The timing supports substantial waiting before checks began. The historical trace lacks a monotonic check-start reading and separate container creation and start timestamps. The replay keeps the wall-clock diagnostic separate from the monotonic margin. It cannot divide the pre-check interval among scheduling, container startup and client initialization.

### Why 12 margins are absent

The [collection code](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/scripts/lib.sh#L100-L125) waited for an init-container termination reason and issued one log request. It suppressed log errors and selected the last line beginning with a JSON object delimiter. An empty selection produced `outcome=failed` and appended the termination reason to the failure label. Each of the [12 affected rows](history/replay/missing.csv) has the label `launcher_did_not_release_Completed`, no launcher object, no JSON parse error and neither monotonic endpoint. The harness skipped retrieval of $t_c$ for these rows. The label documents a missing launcher record. It does not establish that release failed.

**Correction to the archived exclusion note.** The [original note](history/raw/exclusions.md) listed 11 slots and tentatively suggested 020 as the twelfth. The [raw records at lines 107–118](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/raw/a3-concurrency.jsonl#L107-L118) identify slots 002, 004, 005, 006, 013, 015, 016, 019, 038, **042**, 046 and 047 of the second 50-Pod series. [Slot 020 at line 135](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/raw/a3-concurrency.jsonl#L135) has a measured margin of 2,340,460,163 ns. The note reports a subsequent successful termination check for slot 002 and degraded cluster connectivity. The archived rows alone cannot establish the exact cause of each missed log or recover the missing timings.

The five 50-Pod series yielded 50, 38, 50, 50 and 50 margins. Missingness affected 24% of series two and 4.8% of the 50-Pod condition. All 38 observed margins in series two exceeded one second. The reported percentiles describe observed Pods. No imputation or assumption of random missingness enters the calculation.

## Replacing the A3 contribution

For the revised cooperative analysis, [`history.retained()`](history.py) supplies one row per historical A1 or A2 Pod. `history.replacement(new)` accepts one adjudicated row per planned new A3 Pod, with a unique `pod_uid` and a signed integer `delta_pr_ns` or `None` if an endpoint is missing. It requires 305 new UIDs distinct from every archived UID. The new acquisition verifier is responsible for matching the plan, identifying retries, checking generation and validating the new timing components. A missing check-start time alone leaves the total margin usable.

With $n$ measured new A3 margins the revised denominator is $110+n$. It reaches 415 only when all 305 new margins are available. The revised count above 100 ms is two plus the count above 100 ms in the new A3. The revised count above one second comes entirely from the new A3. Negative margins, if present, remain in the denominator and are counted separately. The original A3 rows never enter these revised counts. The historical and replacement campaigns retain their own execution environments and clock definitions.

## Offline verification

Run the following from the directory containing [history.py](history.py) with Python 3.11 or later and its standard library.

```sh
python -B history.py
python -B -m unittest -v test_history
```

The [source manifest](history/replay/sources.csv) records the release paths, Git blob IDs, independent SHA-256 digests, byte counts and line counts for seven unmodified inputs. The [plan](history/raw/experiment-config.json) and the raw identifiers define the expected slots. Each row in the inventory identifies its source line. Blank timing fields denote absent observations.

The replay compares all 16 rows of the [original summary](history/raw/closure-summary-stats.csv) with the [independently reconstructed statistics](history/replay/published-check.csv). It uses the [original analysis convention](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/closure/scripts/analyze.py) of linear interpolation at zero-based rank $(n-1)p/100$ for percentile $p$ and sample standard deviation with denominator $n-1$. Single-observation rows carry the archived convention of zero for the standard deviation. A condition pools observed Pods across series. Pods in one series share load, so the descriptive percentiles do not imply independent replicates. The comparison allows an absolute floating-point difference of $10^{-8}$ ms. Endpoint and count checks use exact integers.

The default command verifies the byte content of all ten derived CSV files. To generate a fresh copy without overwriting existing files, use `python -B history.py --write replay-copy` with a new output directory. The [tests](test_history.py) exercise the archive checks, the 12 missing records, wall-clock precision and the replacement calculations using synthetic new UIDs. No new A3 observations are generated by this procedure.
