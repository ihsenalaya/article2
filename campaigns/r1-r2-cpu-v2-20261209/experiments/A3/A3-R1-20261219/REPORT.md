# A3 · Why release can take seconds at 50 concurrent starts

**The dominant wait occurred before the launcher could check readiness.** At 50 concurrent submissions the median time from policy readiness to the launcher's release decision was **8.702 s**, with a 95th percentile of **19.742 s**. In each of the 195 margins above one second, the agent reported readiness before the launcher's execution cgroup existed. Across those 195 Pods, 98.61% of summed waiting time preceded cgroup creation, 99.63% preceded the first check and 0.37% remained once checking began. The first percentage is included in the second.

**Two observed releases require a qualification.** In two superseded waves the launcher reported release for a generation with an empty Pod binding UID in one case per wave. The later UID-bound generation had a later readiness timestamp. These observations prevent a universal ordering claim across all attempts. They are included in the [sensitivity analysis](results/sensitivity.csv) and described [individually](ACQUISITION.md).

[Per-Pod data](results/a3_pods.csv) · [Complete tables](results/tables.md) · [PDF](results/summary.pdf) · [Methods](FIGURE.md) · [Raw archives](results/archives.csv) · [Offline reproduction](REPRODUCE.md)

![Release margins, time before checks and launcher lifecycle by concurrency](results/summary.svg)

## Results for the 15 retained waves

All durations in this table are milliseconds. Each row represents five waves. The last column counts margins strictly above one second.

| Concurrent Pods | Measured / started | Total median | Total p95 | Positive pre-check n | Positive median | Residual median | Residual p95 | Over 1 s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5 / 5 | 62.098 | 95.914 | 0 | — | 62.098 | 95.914 | 0 |
| 10 | 50 / 50 | 61.033 | 3,670.922 | 15 | 2,771.990 | 45.605 | 96.385 | 13 |
| 50 | 250 / 250 | 8,702.413 | 19,742.417 | 199 | 10,585.511 | 26.595 | 115.548 | 195 |

At ten Pods the pooled median obscures substantial differences between waves. Eight of the 13 long margins occurred in the second wave and none in waves three or four. At 50 Pods the five wave medians were 9.879, 10.468, 9.922, 4.976 and 7.711 s. The respective counts above one second were 44, 42, 41, 35 and 33. The maximum retained margin was 23.525 s. All valid extremes are included.

### Where did the long waits occur?

At 50 Pods, 195 of 250 margins (78.0%) exceeded one second. In these [195 paired observations](results/a3_long.csv) the median total was 10.760 s and the median wait before the first check was 10.734 s. The median part before execution cgroup creation was 10.583 s. From creation to launcher exec the median was 57.91 ms and from exec to the first check it was 15.29 ms. The latter includes a median of 0.329 ms from entry into Go main to the query. These stage medians refer only to elapsed time after readiness.

The remaining delay for these 195 Pods had a median of **22.218 ms**, a p95 of **125.957 ms** and a maximum of **416.478 ms**. Sixteen residuals exceeded 100 ms. The residual sum was 7.893 s out of 2,136.213 Pod-seconds of total margin, with concurrent waits counted once per Pod. At ten Pods all 13 long waits also began before cgroup creation, with a median residual of 21.256 ms and a residual share of 1.846%. In all 208 long cases the pre-check part was larger than the residual. No residual exceeded one second.

## How this revises the historical result

The [historical replay](HISTORY.md) recovered the published 7.740 s median and 25.591 s p95 from the 238 measured starts at 50 Pods. In all 187 historical margins over one second the launcher began checking after the recorded readiness second. The civil-time diagnostic from the start of checking to release had a median of 17.23 ms in those 187 cases. It cannot resolve the earlier stages. The new measurements locate most of that wait on the current system. They do not reconstruct unobserved historical events.

All [12 missing historical records](history/replay/missing.csv) were in wave two at 50 Pods. The old harness obtained no launcher JSON for them. The termination label alone cannot establish release failure. We retained the original rows without imputing timestamps. The replacement wave yielded all 50 margins. The two A3 campaigns have different UIDs and remain separate.

The [revised cooperative inventory](results/cooperative.csv) contains **415 measured margins** from 30 retained A1 starts, 80 retained A2 starts and the 305 new A3 starts. All 415 margins are positive. Of these, 223 exceed 100 ms (1 + 1 + 221) and 208 exceed one second (0 + 0 + 208). Neither the original 293 measured A3 margins nor calibration or superseded starts are counted. The inventory supports a revised sample size and distributions for the cooperative study. The submitted manuscript remains unchanged.

## Completeness, exclusions and sensitivity to retries

The [attempt index](results/archives.csv) lists 457 newly created Pods in 20 waves. Three calibration attempts account for 52 Pods, including one excluded pilot. The 17 primary attempts account for 405 starts. The 15 retained waves supply 305 starts. The first two attempts at position 13 supply a separate set of 100 observations. The [acquisition log](ACQUISITION.md) records the failed initial admission before any trial, the pilot correction, both superseded waves and the restoration checks.

All 305 retained Pods have distinct UIDs and both copies of the release record. Retrieval succeeded on the first API log request in every retained case. All have a matching policy UID, Pod binding and generation throughout the required checks. There were 289 generation 1 and 16 generation 2 observations. The placement decision version remained 1. Every generation was checked against its own UID. Every retained launcher exited normally and both workload observations were running.

**Query errors and log collection are separate.** The launchers recorded 696 unsuccessful policy queries among 4,066 requests, affecting 17 Pods. The counters do not identify the cause of each error. All 17 began checking before readiness, eventually obtained a successful response and had margins below 109 ms. No margin above one second included a reported query error. These counters and the [collection ledger](results/observation.csv) refer to different requests. The two log copies verify collection of a single event and do not increase the sample size.

**Replaced waves.** In attempts `98e3d0057212` and `018d3b54a2ea`, one launcher per wave recorded generation 1 readiness with an empty binding UID. The later generation 2 snapshot carried the correct binding and readiness 8.590 and 8.372 s after the respective release decisions. All 100 duplicate log pairs matched, including those two. The [separate inventory](results/superseded.csv) keeps both readings for every Pod. Pairing either decision with readiness from a different generation would invalidate the comparison. The replacement attempt `76ea794e7e07` met all identity checks. Complete-wave selection conditions the primary estimates on successful linkage. It cannot remove these two observations from the record of system behavior.

For a [sensitivity check](results/sensitivity.csv), each row below uses the readiness timestamp seen by that launcher, even when its later binding check disagreed. Only the first row contributes to the primary 50-Pod results. Pooling seven attempts overweights the third repetition.

| Population at 50 Pods | Waves | Logs | Discordant | Median (s) | p95 (s) | Over 1 s | Residual share in long margins |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Retained | 5 | 250 | 0 | 8.702 | 19.742 | 195 | 0.369% |
| First attempt per position | 5 | 250 | 1 | 8.369 | 20.703 | 193 | 0.402% |
| All primary attempts | 7 | 350 | 2 | 8.899 | 20.982 | 276 | 0.338% |
| Concordant observations across attempts | 7 | 348 | 0 | 8.970 | 20.985 | 274 | 0.337% |

The pre-check component exceeded the residual in every long margin under all four selections. This supports a timing conclusion while preserving the two exceptions to UID-bound ordering.

## What was measured

The [roster](roster.csv) fixes five waves at each of 1, 10 and 50 concurrent submissions. This matches the historical design. The pilot issued each wave from a barrier on the private Azure network. A wave measures a group of concurrent requests. The requests can reach the API at different times and their containers start at different times. The three levels ran in increasing order with no randomization or load on a second worker. Quantiles pool Pods within a level and use linear interpolation at rank (n − 1)p. The [series results](results/a3_series.csv) retain the five separate repetitions. Pods in a wave share the same resources. These descriptive quantiles have no implied sampling confidence level.

The [worker at admission](sessions/20261219T064944Z-solo/preflight.json) was the existing Azure Standard_D8s_v7, with Linux 6.8.0-1064-azure and kubelet v1.30.14. Six logical CPUs were taken offline. The guest reported CPUs 0 and 1 as threads on the same core. [Kubernetes](sessions/20261219T064944Z-solo/setup.json) reported capacity and allocatable CPU of two. Memory remained that of the eight-vCPU VM. The two threads also handled the redirected Hyper-V channels. This profile differs from a native two-vCPU machine. All 15 waves used a single worker boot, the same [images](images.json), the same [instrumented build](build.json) and the [formal controller](https://github.com/ihsenalaya/article2/tree/7e17432b65c223280f3dd0509e2db1d19f858001/campaigns/r1-r2-cpu-v2-20261209/experiments/A3/A3-R1-20261219).

The launcher ran as an init container in audit mode and polled every 100 ms. Its timeout was 150 s. The separate agent poll interval was 5 s. A pinned BusyBox workload checked the shared ready file and slept to permit observation. Evidence mode was simulated. The launch, policy, polling and scheduling times were observed on the live cluster. This study measures the decision of a cooperative launcher. It cannot date the first protected application instruction, a kernel denial, or the behavior of a workload without this launcher. The timeout, instrumentation, image, workload and host profile limit comparisons with the historical run.

All primary times are from the same worker's [raw monotonic clock](TIMING.md). The agent recorded readiness p. The launcher recorded entry to main, then s immediately before its first policy query after client setup, and r after the successful check. The total T = r − p splits exactly into W = max(0, s − p) before checking and R = r − max(p, s) remaining. Each of the 305 integer sums matched exactly. Positive W medians omit zeros. All residual and total statistics use every qualified Pod in the indicated population. The polling period is fixed and cannot establish a causal effect or a strict latency bound.

The [lifecycle trace](LIFECYCLE.md) dates creation of the launcher's execution cgroup and successful exec, each with a ±1 µs representation allowance. The reader also recorded receipt of containerd creation, task creation and start events. Metadata creation can predate cgroup creation. A notification receipt supplies an upper bound on the corresponding event. These observations cannot isolate time spent in the scheduler, runtime or network. [Stage bounds](FIGURE.md) intersect each interval with the wait from readiness to first check. Stage medians generally do not add to the median total.

## Execution and replay checks

The [pilot timestamps](results/times.csv) show submission spreads of 1.269–1.787 ms at ten Pods and 6.140–7.215 ms at 50 Pods. Compute the spread as the range of `submitted_ns` within each retained attempt. All cross-machine [diagnostic bursts](results/clocks.csv) ran from the pilot over the private network. The primary bursts returned 360 of 360 exchanges before, 360 of 360 during and 360 of 360 after the waves. All 15 during bursts covered the respective worker trace window. The maximum width of the selected offset intervals was 0.438140 ms. It does not enter the worker-local durations. Coverage is per wave.

[Replaying the raw data](bundle.py) checks enrollment, UID uniqueness, timing, log coverage, checksums, [restoration](sessions/20261219T064944Z-solo/restored.json) and [Azure release](sessions/20261219T064944Z-solo/power.jsonl). The [closure record](results/closure.json) gives the primary counts. All 15 positions were filled, with zero missing endpoints and zero missing decompositions. The second worker remained deallocated. The [two reservations](results/reservations.csv) total 1,934.53 s at a combined hourly rate of USD 1.059, an estimated USD 0.569 for compute, excluding persistent resources.
