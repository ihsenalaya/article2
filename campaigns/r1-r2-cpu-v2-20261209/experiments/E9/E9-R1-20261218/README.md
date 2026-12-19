# E9 · Scaling RuntimeGuard on the existing CPU cluster

## Final results

**48 of 48 deployments evaluable, with all seven excluded attempts retained.** See the [scientific report](REPORT.md), [trial-level table](results/deployment.csv), [confidence intervals and figures](results/figures/tables.md), [raw observations](sessions/), [coverage register](results/analysis/coverage.json) and [restoration and deallocation](sessions/20261218T212759Z-split/power.jsonl). The historical two-vCPU protocols remain separate. External review is pending.

Use the [reproduction guide](REPRODUCE.md) to check the [file digests](SHA256SUMS), run the tests and regenerate all numerical results and figures from the public archives. The following design records the initial plan. The [attempt history](REPORT.md#attempt-history-and-review-status) documents the changes during collection.

## Registered design · 18 December 2026

This directory separates the E9 series from concurrent CPU and GPU work. An entry on the [roster](roster.csv) is a planned measurement. A completed trial requires a sealed attempt, raw observations and validation. Calibration is separate. This protocol does not report any outcome.

The author's 18 December reduction changes replication for population and placement from five to three. Three fresh deployments at each of 16 distinct configurations give 48 independent trial slots. Three is the smallest count allowing an observed middle run and both extremes. It preserves the planned replication of the other factors. This design describes variation on this bench. Three trials give imprecise intervals and cannot support an equivalence or a rare-event claim. No particular precision is guaranteed. Never count multiple Pods or seconds as independent replicates.

| Question | Conditions in the roster | Quantities |
| --- | --- | --- |
| R1.4 E9 and R2.7 | P1, P10, P50, P100, Psplit | 1, 10, 50, 100 on A or 50 on each of A and B, maxPods 110 per worker |
| R2.12 | P100, P100x, P150x, P200x | 100 at 110 and 100, 150, 200 at 250 on A |
| R1.4 E9 updates | U0, P50, U1, U10 | 0, 0.1, 1, 10 signed updates/s in aggregate |
| R1.4 E9 event rate | E1000, P50, E50000, E100000 | 1,000, 10,000, 50,000, 100,000 attempted opens/s in aggregate |
| R1.4 E9 rule count | P50, R100, R1000 | 10, 100, 1,000 distinct explicit rules per policy, evenly split between files and programs |

P100 is shared across two questions. Each P50 observation is the same physical trial wherever cited. The reference uses 50 Pods on A, maxPods 110, 0.1 signed update/s, 10,000 opens/s and ten rules. The two-worker condition doubles available worker CPU. It measures the combined placement and capacity change. Limit changes and use of B are grouped to avoid repeated node disruption and idle VM charges. The fixed random seed is 20261218. See [order generator](roster.py). This ordering may confound time with topology.

Use the existing D8s_v7 workers, enforce mode with the R2.2 extensions, a fresh namespace and UIDs, and a fixed total offered rate across population levels. Warm up for 60 s and measure for 180 s. Pin binaries before formal trials. Check creation, activity, signatures and clean removal in excluded pilots. Run only one load at a time under exclusive CPU reservations. Confirm prior Pods and policy state have cleared before the next slot.

## Endpoints and exclusions

Match UID, node, container identity, readiness, applied policy generation and cgroups to independent application activity over the same window. Require successful activity in each second for sustained activity. Separately count UIDs with a verified signed report during that interval. Report attempted and achieved rates, CPU and memory on each worker and for the agent, CPU per operation, API requests per cycle, cycle time, application and publication delays, missed generations and event counters. Keep node-wide counters separate from workload operations. Measure intervals on the same monotonic clock. For events on different machines retain contemporaneous offset bounds and indeterminate order.

For R2.12 distinguish a scheduling limit from a product limit. Describe 100 as intermediate only if 100 are sustained at P100x and more than 100 are sustained at P150x or P200x with the same limit and load. This result would concern the eight-vCPU configuration only. Historical two-vCPU reruns are outside E9.

Keep all attempts, including interrupted attempts and hardware or instrumentation failures. Repeat a technical failure under a new identifier after diagnosis. Retain saturation, missed requests, genuine loss or unenforced operations as measured outcomes. Missing counters are unknown. Do not select by performance or pool changed builds. Publish individual trials, condition summaries and descriptive 95% intervals over trial-level observations, with counts and reasons for every exclusion. Fit no linear model without evidence that the relationship is approximately linear.
