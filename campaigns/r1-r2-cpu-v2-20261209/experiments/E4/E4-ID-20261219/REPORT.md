# E4-ID · Identity across four Kubernetes lifecycle transitions

**19 December 2026 · Functional evidence for R1.4**

All 80 pairs show the expected identity changes and valid report signatures at both states. **53 pairs also satisfy the complete policy linkage checks.** The 60 pairs from groups with successful calibration include 53 matches. The 20 cross-worker pairs are a descriptive follow-up after unsuccessful calibration. None of those pairs meets the linkage criterion.

| Transition | Paired states | Expected lifecycle | Two signatures | Both linked | Both policy lists include the selected leaf | Both reports name the selected leaf |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Recreate on A | 20 | 20 | 20 | 20 | 20 | 2 |
| Restart on A | 20 | 20 | 20 | 13 | 20 | 7 |
| Add ephemeral container | 20 | 20 | 20 | 20 | 20 | 2 |
| Recreate on B, descriptive | 20 | 20 | 20 | 0 | 20 | 5 |
| **All observations** | **80** | **80** | **80** | **53** | **80** | **16** |

Every column counts pairs. Each leaf comparison uses the container selected **at that state**. For ephemeral containers the second state selects the newly added container. The original container is observed separately and remains present. The last two columns use different fields and answer different questions.

![Identity changes, report linkage and leaf comparisons by repetition](results/summary.svg)

[Vector PDF](results/summary.pdf) · [Study pairs](results/pairs.csv) · [Per-state counts](results/groups.csv) · [Policy and report labels](results/verdicts.csv) · [Additional checks](results/agreement.csv)

## What the measurements establish

Recreation on A or B changed the Pod UID, decision, policy object and selected container. Restart kept the Pod and policy and replaced the container exactly once in all 20 cases. Each previous container ID matches the recorded completed process with exit code zero. Adding an ephemeral container kept both the original Pod and its initial container. Across the four batches there are 120 distinct Pod UIDs and 160 distinct selected container IDs. All 160 report signatures verify against the corresponding worker key.

For restart repetitions **11–15, 17 and 20**, both readings show a rejected policy marked `ReplayDetected` in `audit` mode. The same combination appears at both states of all 20 cross-worker pairs. In those 54 states the signed report labels are `authorized` and `conform`, but the complete decision and policy hash checks do not agree. In the other 106 states the policy is verified and active in `enforce` mode. Positive linkage and all additional agreement checks coincide on the same 53 pairs. All 27 discordant pairs remain in the denominator. The difference is already present before each transition. These observations cannot establish its cause or attribute it to a restart or change of worker.

The policy lists include all 180 application leaf observations across the 160 states. In 73 of the 160 states the single signed cgroup ID names the selected application leaf. Only 16 of 80 pairs have that exact match at both states. The signed cgroup ID appears in the policy list in all 160 states. This separates observed container attribution from report validity and Pod-level linkage.

In the ephemeral group, all 20 policy lists include both application leaves measured after addition. Of the 20 second reports, 5 name the new leaf, 7 the original workload leaf and 8 another ID on the policy list. The measurements do not identify the owner of the other ID. A Pod-level match alone cannot attribute a report to the ephemeral container.

## Acquisition and checks

The [roster](roster.csv) fixes 20 pairs per condition. Three groups ran on A and the final group spanned A and B. Each group consists of concurrent subjects in a single batch. Each pilot has its own namespace. No pilot enters the estimates. The chronological [attempt inventory](results/attempts.csv) links the raw files in [sessions](sessions/) to the [acquisition notes](ACQUISITION.md). Complete observations with adverse results count in the denominator. The results are descriptive. A single batch per condition does not support independent-repetition confidence intervals or causal comparisons across conditions.

An existing Azure CPU cluster in East US 2 supplied the control plane and pilot (4 vCPU each) and workers A and B (8 vCPU each). Kubernetes requests ran on the private pilot. A local reader on the matching worker recorded the named container's cgroup path, inode, parent and populated state between two Pod observations. The live identity includes the worker boot. Workloads only ran non-root sleep processes, with no mounted service account token, application traffic or interactive attachment. The [image digests](images.json), boot IDs, kernel, container runtime, and before and after inventories accompany the measurements.

The calibration amendment established a common minimum poll delay of 40 s before any study batch. The [reader](replay.py) checks that the first structurally complete poll at or after this cut supplied the archived snapshot. No part of the selection rule tests whether the fields agree. An unchanged Pod also requires a signed sequence later than the report read immediately after the transition. API polls are sequential and do not form an atomic distributed snapshot. The results concern the retrieved states and do not identify the first instant a policy became effective.

A linked pair requires two different signed payloads, the expected identities, matching generation, the policy and decision hashes, a verified active policy and the expected agent digest in each state. The [worker keys](pins.json) agree with [QCPU run 02](../../../qcpu/cloud/records/run-02). The offline reader separately checks the recorded policy specification, workload image, path list and references. See [field definitions](FIELDS.md) for all denominators and [reproduction](REPRODUCE.md) for independent verification.

The signing fixture uses synthetic upstream metadata for the model, Pod specification and upstream hash inputs. The Pods, Kubernetes identities and local cgroup observations are live. Private placement credentials are excluded from Git. The public data contain the signed agent reports and digests of the placement material. Archived probes, polling records and selected observations are available for inspection.

## Clocks and reservation accounting

The controller used its own monotonic clock for the observation delay. The actual poll starts ranged from 40.391 to 42.797 seconds in the study batches. Worker cgroup reads used CLOCK_MONOTONIC on that worker. The original QCPU probe and clock replay programs ran over the private Azure network from the pilot. Independent replay recovered 912 observed exchanges from 38 diagnostic intervals. This count includes session boundaries, three accepted pilots, the reviewed A to B pilot and all four measured batches. The widest of the 38 selected offset intervals was 645,867 ns. The complete [interval table](results/clocks.csv) gives the worker and both bounds for each exchange group. No offsets are transferred between boots. No claim is made about intermachine event order, startup latency or the duration of protection.

The [four reservations](results/reservations.csv) span 3,043.70 seconds in total, including unsuccessful admissions and release. Their combined compute estimate is USD 1.016 at the campaign rates, excluding persistent resources. The estimate is based on the recorded rate schedule. Actual billing was not measured. The final [Azure receipt](sessions/20261219T081820Z-split/power.jsonl) records all four instances deallocated and no pending lease. All 12 attempts have a cleanup receipt. Five pilots were held, three pilots passed and the four scheduled batches were recorded. The held pilot on two workers has a separate measurement review. The admission that failed before namespace creation is listed in the reservation table only.

## Scope for the revision

These are positive lifecycle observations. The data support statements about identity continuity and the correspondence of fetched policy and report fields. There was no attempted use of an old authorization, denied-operation challenge or measurement of enforcement at first access. **Zero full R1.4 security trials are credited.** An `authorized` field is an agent label. It cannot establish the outcome of an operation. The [historical capacity experiment](../../../review/E4/E4-coverage-20261219/README.md) is a different E4. Its measurements do not enter these totals.
