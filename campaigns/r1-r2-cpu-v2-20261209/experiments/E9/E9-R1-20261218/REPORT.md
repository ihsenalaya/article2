# RuntimeGuard scaling under a fixed aggregate workload

**E9 · 18 December 2026 · R1.4 E9, R2.7 and the eight-vCPU part of R2.12**

**48 of 48 planned deployments are evaluable.** All three 200-Pod measurements sustained activity on every Pod in every second. At 10 policy updates/s only 774 of 5,400 updates had an applied receipt by the end of the measurement windows. No Pod met the every-second activity criterion in those three runs. These are simultaneous findings about different workloads. An explicit zero drop count can coexist with both application refusals and missing generation confirmations.

[Trial counts and exclusions](results/analysis/coverage.json) · [Per-deployment results](results/deployment.csv) · [Tables with 95% intervals](results/figures/tables.md) · [Population PDF](results/figures/population.pdf) · [Factors PDF](results/figures/factors.pdf) · [Reproduction](REPRODUCE.md)

## Study design

The [registered roster](roster.csv) contains three fresh deployments for each of 16 configurations. The reduction from five to three deployments for population and placement was made before measurement. Each repetition uses new Pods and UIDs on the same bench. Several figures reuse P50 and P100. Each deployment enters the experiment total once. Three replicates permit a descriptive comparison with wide uncertainty. Seconds, calls and UIDs are nested observations. The [95% Student intervals](STATS.md) use the deployment as the unit and do not account for systematic configuration, ordering or time effects. Bounds can exceed physically possible values.

The existing Azure pilot and control plane ran with one or two Standard_D8s_v7 workers. The workers used Linux 6.8.0-1064-azure, kubelet v1.30.14 and containerd 2.2.1, with eight vCPUs each. The revision agent ran in enforce mode with six LSM hooks. The [build record](agent/README.md) traces the startup, timing, extension and priority changes through the instrumented build from 5161f7c6. The [image digest](oci.json) starts 9cf2c870 and the [workload](workload/README.md) v2 executable digest starts c503a16b. The [original image list](images.json) identifies the baseline and the workload container. The Git checkpoint in each preflight identifies the publication state at setup.

A fresh workload warms up for 60 s and runs for 180 s. An open of /etc/hostname is counted from its application return code. Offered slots, actual attempts, successful opens and kernel events have separate counters. One factor varies at a time around P50 (50 Pods on A, maxPods 110, 10,000 aggregate offered opens/s, 0.1 signed updates/s, ten explicit rules). In the population study the offered share falls from 10,000/s per Pod at P1 to 50/s at P200x. Individual shares are in the [deployment table](results/deployment.csv).

## Population, placement and node capacity · R1.4 E9, R2.7 and R2.12

A sustained Pod must pass identity, policy, container stability and readiness checks and complete at least one successful application open in **each** of the 180 local one-second bins. A second analysis requires at least one success inside a common interval guaranteed by packet order. These endpoints distinguish intermittent service from persistent activity. The signed subset additionally requires an identity-bound report with a valid signature. See [activity criteria](ACTIVITY.md), [individual results](results/deployment.csv), [worker timing](results/timing/windows.csv) and [per-UID intersection](results/timing/overlap_uid.csv).

![Activity, report coverage and resource use](results/figures/population.svg)

Counts below follow repetition order. Rates and resource use are means over three fresh deployments. The offered total is 10,000 opens/s throughout. A single worker supplies eight vCPUs. The split configuration supplies 16. CPU and memory sum across workers.

| Condition | Requested per worker | Limit per worker | Sustained, by run | Common interval, active with signed report | Successful opens/s | Agent cores | Agent MiB |
| --- | --- | ---: | --- | --- | ---: | ---: | ---: |
| P1 | 1 | 110 | 0 / 0 / 1 | 1 / 1 / 1 | 7,641.21 | 0.081 | 128.1 |
| P10 | 10 | 110 | 10 / 10 / 10 | 10 / 10 / 10 | 9,999.07 | 0.130 | 127.4 |
| P50 | 50 | 110 | 50 / 50 / 35 | 50 / 50 / 50 | 9,971.29 | 0.170 | 128.6 |
| P100 · A | 100 | 110 | 94 / 97 / 100 | 100 / 100 / 100 | 9,982.61 | 0.223 | 129.6 |
| Psplit | 50 + 50 | 110 | 95 / 98 / 100 | 100 / 100 / 100 | 9,989.38 | 0.261 | 222.5 |
| P100x · B | 100 | 250 | 84 / 97 / 98 | 100 / 100 / 100 | 9,960.58 | 0.226 | 132.2 |
| P150x · C | 150 | 250 | 150 / 150 / 149 | 150 / 150 / 150 | 9,997.25 | 0.293 | 132.8 |
| P200x · D | 200 | 250 | 200 / 200 / 200 | 200 / 200 / 200 | 9,999.07 | 0.338 | 133.6 |

**Capacity.** At 250 slots, the three completed 200-Pod runs sustained all 200 and achieved 9,999.07 successful opens/s on average (descriptive 95% interval 9,998.99–9,999.14). Across those deployments 504 scheduled operations were skipped and none of the attempted opens failed. All 3,600 in-window report revisions satisfied the E9 binding, signature, verifier and compliance checks. Two additional 200-Pod starts failed with a decision-ledger conflict before measurement. Their preservation matters for deployment reliability.

All 100 UIDs at B had a successful operation and a signed report within the common interval on each run. None of the three runs sustained all 100 at every second. The registered criterion for calling 100 a reliably sustained intermediate level therefore remains unmet. The observations at 150 and 200 are direct measurements at smaller per-Pod offered rates. Neither a monotone capacity curve nor a maximum follows. In particular these results do not resolve simultaneous execution under the submitted two-vCPU sleep workload.

**Placement.** The split placement achieved 9,989.38 successful opens/s (95% interval 9,963.28–10,015.48) versus 9,982.61 (9,941.75–10,023.46) on A alone at 110 slots. The split runs used 0.261 agent cores and 222.5 MiB combined, versus 0.223 cores and 129.6 MiB on A. The deployments supply no evidence of equivalence or an isolated placement benefit. This is a joint change in placement and compute capacity. The limit comparison also needs caution. P100 and P100x shared the requested population but ran at different times. Initial grant handling changed during the campaign.

**Reconciliation and first receipts.** At 10, 50, 100, 150 and 200 Pods on A the means were 42, 202, 402, 602 and 802 API transport calls per completed reconciliation cycle, respectively. Mean cycle durations were about 0.143, 5, 10, 15 and 20 s. A cycle includes waiting and can return early. At 200 Pods the initial policy activation and first signed publication receipts averaged 17.73 s and 37.77 s from the initial decision request. These are pilot-observed delays under the staged startup procedure. Each duration starts at the corresponding request. The two watch streams arrive independently.

## Frequency of signed policy changes · R1.4 E9

![Frequency, event rate and policy size](results/figures/factors.svg)

Each row combines the three 180 s windows on A at 50 Pods, 10 rules and 10,000 offered opens/s. The activation rate divides the count confirmed by the window end by 540 s. Late confirmations use a ten-second follow-up on each deployment. A publication is a matching signed report received by collection close for that update. An unconfirmed update could have been applied without an observed matching receipt.

| Updates offered/s | Issued | Confirmed by end | Applied receipts/s | Late | Still unconfirmed | With publication | Sustained Pods by run | Successful opens/s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| 0 | 0 | 0 | 0 | 0 | 0 | 0 | 50 / 50 / 50 | 9,999.11 |
| 0.1 | 54 | 54 | 0.100 | 0 | 0 | 50 | 50 / 50 / 35 | 9,971.29 |
| 1 | 540 | 527 | 0.976 | 13 | 0 | 517 | 25 / 20 / 25 | 9,511.27 |
| 10 | 5,400 | 774 | 1.433 | 83 | 4,543 | 53 | 0 / 0 / 0 | 1,307.67 |

At 10 updates/s the pilot received successful API responses for all 5,400 requests. Only 14.33% had an applied receipt by window end. The application returned EPERM on 4,693,325 opens. Successful throughput averaged 1,307.67/s (95% interval 895.03–1,720.31). The less restrictive common-interval counts were 50, 50 and 49 active UIDs, with 16, 9 and 7 respectively having a bound signed report inside that interval. U0 had no failed opens. P1 concentrated all updates on one UID and left 11 of 54 updates unconfirmed by close. The distribution of update targets changes with population.

Mean update activation receipt delays at 0.1, 1 and 10 updates/s were 3.79, 5.05 and 4.50 s. Corresponding publication receipt delays were 19.90, 20.76 and 5.80 s. These are equally weighted means of run means conditional on receipt. Only 31, 15 and 7 updates had matching publications in the three U10 deployments. The smaller observed delay at U10 reflects a highly selected subset. U0 has no update delay.

In the 900 in-window report revisions at U10 the external verifier returned 56 valid verdicts. Of these, 53 also satisfied the E9 join and zero passed the additional positive compliance criterion. The three valid verdicts outside the join are [documented by revision](results/activity/verifier_failures.csv) (460258, 515651, 532584). Mean time from report receipt to verdict rose from 4.75 ms at U1 to 11.97 s at U10. This includes queueing and waiting for policy state in the pilot's four-thread verifier pool. It is an end-to-end delay, including time outside cryptographic processing.

## Offered operations and event loss · R1.4 E9

The offered rate controls file-open attempts. The independent kernel counters cover the whole worker. An attempted open can generate an event even if the application receives an error. For each level the application rate excludes both skipped operations and failed calls. Publication latency is the mean time from initial policy request to first bound signed report receipt. See [full statistics](results/analysis/stats.csv) for the corresponding update delays and intervals.

| Offered opens/s | Successful opens/s | Emitted events/s | Failed calls across runs | Skipped | BPF drops | Agent cores | First publication (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 999.99 | 999.98 | 0 | 5 | 0 | 0.114 | 21.39 |
| 10,000 | 9,971.29 | 9,999.07 | 15,000 | 504 | 0 | 0.170 | 24.29 |
| 50,000 | 49,663.67 | 49,996.75 | 179,878 | 1,739 | 0 | 0.377 | 23.03 |
| 100,000 | 99,990.90 | 99,990.96 | 0 | 4,916 | 0 | 0.558 | 20.64 |

At 50,000/s, all 36 affected UIDs received a policy change. Each UID's last EPERM was in the one-second bin containing its worker-local policy activation mark. No unchanged UID in those runs had an EPERM. At 100,000/s no open failed. These observations establish a [timing association](ASSOCIATION.md). They cannot identify a causal threshold. The [by-trial counts](results/association/by_trial.csv) retain unaffected and unchanged UIDs. Report the explicit drop counter separately from access refusals.

## Policy size · R1.4 E9

The workload holds 50 Pods, 10,000 offered opens/s and 0.1 updates/s fixed. Half of the explicit rules cover files and half cover executables. The agent's per-operation cost divides total agent CPU time by successful application opens.

| Rules | Agent cores | Agent MiB | Agent µs per successful open | Mean cycle (s) | API calls/cycle | Successful opens/s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 0.170 | 128.6 | 17.07 | 5.00 | 202 | 9,971.29 |
| 100 | 0.176 | 129.4 | 17.63 | 5.00 | 202 | 9,997.20 |
| 1,000 | 0.201 | 144.0 | 20.12 | 5.00 | 202 | 9,999.07 |

At 10 and 1,000 rules the descriptive 95% intervals for CPU µs per successful open were 16.27–17.87 and 17.47–22.76. Agent memory increased by about 15.4 MiB between these settings. Three deployments per setting provide limited precision. The data describe this rule mix and application workload.

## Cross-checks and uncertainty

**Operations.** Across all conditions, 151,740,000 offered slots split into 145,265,041 successful operations, 6,461,727 failed opens (all EPERM) and 13,232 skipped slots. Every attempted operation has an outcome. The kernel counters recorded 151,726,725 generated and 151,726,728 emitted events in the sampled intervals, with zero explicitly dropped. Separate reads can straddle ongoing activity. Fourteen deployments had nonzero boundary residuals, ranging from −4 to +3. The outer quiescent reads balanced on each worker in every deployment, with zero recorded drops. These differing populations and observation spans preclude using the difference between kernel counts and successful application operations as a loss estimate.

**Timing.** The private pilot collected [510 clock anchors](results/timing/anchors.csv) on the participating workers before, during and after the measurements, with 12,240 of 12,240 exchanges usable. The widest selected offset intervals in the three phases were 0.403, 0.341 and 0.423 ms respectively. The largest span from the lowest to highest offset bound on a single worker within a trial was 2.828 ms. This observed span supplies no global drift bound. The [clock method](TIMING.md) retains the full nominal 180 s on each local clock and bounds the common subset by packet order. Its duration was 113.61–155.16 s across trials (median 115.40 s). Only complete, enclosed seconds count in this sensitivity analysis. A nonzero overlap count cannot establish uninterrupted service over the nominal window.

All 3,333 distinct application UIDs were ready and stable and had a successful operation in their nominal window. Of these, 3,011 met the every-second endpoint and all 3,011 had a bound signed report. The conservative overlap included a successful operation for 3,332 UIDs and both success and a bound signed receipt for 3,215. Pooling these counts checks accounting across different conditions. It would be inappropriate to infer a single service probability from them.

**Decisions.** The custodian checked the [9,975 signed decisions](issuer-counts.csv) from the 48 included deployments against their encrypted batches. All had a matching successful API response. Each of the 3,333 initial requests has activation and signed publication receipts. Out of 6,642 updates, 1,986 had a confirmation by window end, 102 had a late confirmation and 4,554 lacked an observed confirmation at close. Of the latter, 4,543 occurred at U10 and 11 at P1. Only 1,189 updates had a matching signed publication before collection closed. Periodic evidence can skip short-lived generations. The [event-level table](results/timing/requests.csv) retains times and bounds for each decision. For 74 initial requests the report receipt preceded the pilot's first matching policy activation receipt. Retrospective joins allow this ordering. Subtracting these delays would not estimate signing time.

**Evidence.** Out of 19,998 in-window report revisions, 19,086 received valid external verdicts, 19,083 passed both the verdict and the E9 identity join and 18,484 of those passed positive compliance. The 912 negative verifier verdicts had decision and policy hash disagreements. In 289 cases the pair matched another observed generation, and in 623 it had no match. The [exception ledger](results/exceptions.jsonl) preserves the observations. No post hoc reassignment changes the original verdict. All 33,514 signed watch records across the full included journals, including setup and follow-up, passed signature verification. Independent replay of their verdicts yielded zero disagreements. The [verification totals](results/verification_totals.json) keep cleanup snapshots, invalid attempts and calibration separate.

**Trend diagnostics.** The [exploratory screen](TRENDS.md) retained only three straight-line descriptions. Calls per cycle rose by 4.0024 per requested Pod at 110 slots (nominal 95% interval 3.9990–4.0057, R² = 0.999999). Between 100 and 200 Pods at 250 slots the calls were exactly 2 + 4 × population (zero residual variance), and the mean cycle grew by 100.00025 ms per Pod (99.99953–100.00097, R² > 0.999999). These are local descriptions of instrumented API traffic and cycle duration. They do not predict application capacity. See the [coefficients](results/trends/coefficients.csv) and [diagnostics for all candidate outcomes](results/trends/diagnostics.csv).

## Attempt history and review status

The 55 formal attempts comprise 48 included deployments and seven excluded attempts. All seven have replacement attempts with fresh identifiers. Six lacked a complete closing journal. A seventh retained a closing journal but failed the timing requirement. Eight calibration deployments and two additional preflight-only sessions are outside the formal denominator. The [attempt register](results/attempts.jsonl), [raw directories](sessions/) and [verification receipts](checkpoints/verified/) preserve the audit trail.

| Excluded attempt | Observation and action |
| --- | --- |
| R100-01-9b78952c7611 | [HTTP client interruption](AMENDMENT-1.md). Separate update clients and move to generator v2. |
| U1-01-436814299358 | [Two stopped sandboxes](AMENDMENT-2.md). Check CRI readiness before signing. |
| P50-01-435feaa26e0f | [Incomplete clock collection](AMENDMENT-3.md). Separate progress reporting from clock collection. |
| P50-01-eb089e751573 | [Workstation restart](RECOVERY.md). Recover surviving traces and verify ownership before restarting. |
| P10-02-2df030e0b51b | [Ledger size limit](AMENDMENT-4.md). Four of ten Pods started. Record retirement of expired E9 state. |
| P200x-02-f8ec258eea14 | [Write conflict](AMENDMENT-5.md). 199 of 200 started. Space the initial grants. |
| P200x-03-0a3c65fe0918 | [Another write conflict](AMENDMENT-6.md). 199 of 200 started. Wait for the operator's verification of each initial grant. |

The included throughput estimates are conditional on a successful startup. Replacing failed preparations does not remove their scientific relevance. Adverse observations during completed windows are retained. The [replay guide](REPRODUCE.md) identifies undefined quantities such as a rate denominator of zero and missing publication receipts. Absence of a receipt is an endpoint. It cannot be filled with a fabricated latency.

The [ten reservations](results/reservations.csv) sum to 25,951 s including startup and release. Their estimated E9 compute charge is USD 7.92 at the recorded rates, before any additional storage or networking costs. This estimate is separate from invoices and from the cumulative campaign ledger. The [final power log](sessions/20261218T212759Z-split/power.jsonl) confirms restoration, deallocation of all four VMs and release of the reservation. [Remote publication receipts](publication.csv) cover the work through the pre-final checkpoint.

The series is usable for the measured configurations and the stated three-replicate design. Sections 7.1, 7.3 and 8.5 can report these configurations, the two activity definitions and the measured counts. Any capacity statement in the introduction or conclusion should stay within the observed configurations. The submission manuscript, historical data and reviewer correspondence are unchanged. Independent external review is pending.
