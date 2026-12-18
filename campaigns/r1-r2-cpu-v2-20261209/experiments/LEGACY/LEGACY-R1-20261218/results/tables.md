# R2.12 · Historical scale experiments on worker A

In **5/5** E4 deployments, the evidence confirms that all 100 application containers ran throughout the same 40 s. Every one of those 100 UIDs also had a valid report in the same trial in **5/5** deployments. The stricter requirement of joint execution and reporting within the hold was met for all 100 UIDs in **5/5** deployments. These counts require affirmative evidence. The individual bounds below retain ambiguous cases.

The worker had eight online vCPUs, with user space confined to logical CPUs 0 and 1, two SMT siblings. Kubernetes advertised eight CPUs and 110 Pod slots. The audit workload ran `sleep 3600`. These results apply to the constrained worker. They cannot establish performance on a native two-vCPU machine or behavior under a sustained stream of application requests.

## Policy activation by population

E1 comprised 20 deployments. Five independent E4 deployments used the same activation endpoint before a separate hold. The pilot measured from each creation request to receipt of the first matching policy list with an active decision and an enforcement readiness timestamp. Delays include signing, API and polling time. The Pod Ready condition is a separate observation.

| Series | Pods | Active / requested | Means / planned | Mean (ms) | 95% CI (ms) | Median (ms) | Min (ms) | Max (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | 1 | 5/5 | 5/5 | 3457.41 | [1375.36, 5539.46] | 4504.21 | 1503.29 | 5004.27 |
| E1 | 10 | 50/50 | 5/5 | 3782.73 | [2631.04, 4934.41] | 3511.15 | 2773.85 | 5239.41 |
| E1 | 50 | 249/250 | 5/5 | 10710.40 | [10272.31, 11148.49] | 10589.44 | 10427.38 | 11324.48 |
| E1 | 100 | 500/500 | 5/5 | 22230.78 | [21551.85, 22909.72] | 22157.04 | 21521.23 | 22979.80 |
| E4 | 100 | 500/500 | 5/5 | 22411.28 | [21394.73, 23427.84] | 22312.01 | 21202.72 | 23379.61 |

The delay statistics summarize equally weighted deployment means over observed activations. A deployment with no activations has no mean delay. The nominal two-sided Student interval uses replicate means and assumes independent, approximately normal means. With five repetitions it is descriptive. A dash denotes an undefined estimate or an interval with fewer than two observations or zero sample variance. Counts and bounded proportions are reported directly.

## Individual deployments at the activation freeze

Free slots were measured before submission. Each stage count uses all requested Pods as its denominator. The last two columns summarize only the activated subset. Running and Ready are first detections before the freeze.

| Slot | Free slots | Requested | Created | Assigned | Running | Ready | Decisions | Active | Mean (ms) | Median (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LEGACY-E1-N001-01 | 107 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1771.02 | 1771.02 |
| LEGACY-E1-N001-02 | 107 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 4504.26 | 4504.26 |
| LEGACY-E1-N001-03 | 107 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 4504.21 | 4504.21 |
| LEGACY-E1-N001-04 | 107 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1503.29 | 1503.29 |
| LEGACY-E1-N001-05 | 107 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 5004.27 | 5004.27 |
| LEGACY-E1-N010-01 | 107 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 2773.85 | 2515.82 |
| LEGACY-E1-N010-02 | 107 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 5239.41 | 5013.07 |
| LEGACY-E1-N010-03 | 107 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 4020.34 | 2333.51 |
| LEGACY-E1-N010-04 | 107 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 3511.15 | 3726.65 |
| LEGACY-E1-N010-05 | 107 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 3368.88 | 3518.64 |
| LEGACY-E1-N050-01 | 107 | 50 | 50 | 50 | 50 | 50 | 50 | 49 | 10560.37 | 11999.30 |
| LEGACY-E1-N050-02 | 107 | 50 | 50 | 50 | 50 | 50 | 50 | 50 | 10589.44 | 11504.14 |
| LEGACY-E1-N050-03 | 107 | 50 | 50 | 50 | 50 | 50 | 50 | 50 | 10650.32 | 11017.40 |
| LEGACY-E1-N050-04 | 107 | 50 | 50 | 50 | 50 | 50 | 50 | 50 | 11324.48 | 12256.99 |
| LEGACY-E1-N050-05 | 107 | 50 | 50 | 50 | 50 | 50 | 50 | 50 | 10427.38 | 11495.32 |
| LEGACY-E1-N100-01 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22498.32 | 24556.24 |
| LEGACY-E1-N100-02 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 21997.52 | 24029.73 |
| LEGACY-E1-N100-03 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22157.04 | 23549.22 |
| LEGACY-E1-N100-04 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 21521.23 | 23461.33 |
| LEGACY-E1-N100-05 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22979.80 | 25004.85 |
| LEGACY-E4-N100-01 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22909.16 | 25701.80 |
| LEGACY-E4-N100-02 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 23379.61 | 24985.78 |
| LEGACY-E4-N100-03 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 21202.72 | 23104.17 |
| LEGACY-E4-N100-04 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22312.01 | 24287.62 |
| LEGACY-E4-N100-05 | 107 | 100 | 100 | 100 | 100 | 100 | 100 | 100 | 22252.92 | 24501.29 |

The four failure categories are mutually exclusive. A late assignment is a subset of placement timeouts. It leaves the original failure in place.

| Slot | Create failure | Placement timeout | Decision failure | Convergence timeout | Late assignment |
| --- | --- | --- | --- | --- | --- |
| LEGACY-E1-N001-01 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N001-02 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N001-03 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N001-04 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N001-05 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N010-01 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N010-02 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N010-03 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N010-04 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N010-05 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N050-01 | 0 | 0 | 0 | 1 | 0 |
| LEGACY-E1-N050-02 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N050-03 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N050-04 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N050-05 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N100-01 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N100-02 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N100-03 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N100-04 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E1-N100-05 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E4-N100-01 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E4-N100-02 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E4-N100-03 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E4-N100-04 | 0 | 0 | 0 | 0 | 0 |
| LEGACY-E4-N100-05 | 0 | 0 | 0 | 0 | 0 |

## E4 · Simultaneous execution and report coverage

Each range gives a lower and upper UID count out of 100. The lower count requires an uninterrupted application lifetime or a valid report whose signing bounds are wholly inside the window, as applicable. The upper count includes candidates with uncertain boundary membership. Joint coverage requires both conditions for the same UID. The last column uses only UIDs definitely running for 40 s as its denominator.

| Repetition | Running 40 s | Valid in trial | Running with trial report | Valid in 40 s | Joint in 40 s | Joint / definitely running |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 100–100 | 100/100 | 100/100 | 100–100 | 100–100 | 100/100 |
| 2 | 100–100 | 100/100 | 100/100 | 100–100 | 100–100 | 100/100 |
| 3 | 100–100 | 100/100 | 100/100 | 100–100 | 100–100 | 100/100 |
| 4 | 100–100 | 100/100 | 100/100 | 100–100 | 100–100 | 100/100 |
| 5 | 100–100 | 100/100 | 100/100 | 100–100 | 100–100 | 100/100 |

The worker started its fixed interval after the pilot froze the activation results. The bounds on the gap between these events account for uncertainty across hosts. Worker times are monotonic within each recorded boot.

| Repetition | Minimum gap (ms) | Maximum gap (ms) | Worker start (ns) | Worker end (ns) |
| --- | --- | --- | --- | --- |
| 1 | 668.87 | 769.18 | 1820885889553 | 1860885889553 |
| 2 | 662.98 | 763.65 | 1996383992430 | 2036383992430 |
| 3 | 667.93 | 768.33 | 295459081624 | 335459081624 |
| 4 | 655.31 | 755.65 | 611437458460 | 651437458460 |
| 5 | 634.69 | 734.94 | 781761748713 | 821761748713 |

## E4 · Appraisal of signed revisions

The verifier rejected 0 of 923 signed revisions across the five trials. Revisions may repeat per UID. The positive count additionally requires authorization and compliance. The last column counts distinct UIDs with a positive revision definitely signed in the hold. The enrolled audit agent labelled its evidence mode simulated.

| Repetition | Signed | Signature verified | Valid | Rejected | Positive | Positive UIDs in 40 s |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 174 | 174 | 174 | 0 | 172 | 99/100 |
| 2 | 172 | 172 | 172 | 0 | 160 | 94/100 |
| 3 | 169 | 169 | 169 | 0 | 163 | 96/100 |
| 4 | 223 | 223 | 223 | 0 | 211 | 94/100 |
| 5 | 185 | 185 | 185 | 0 | 181 | 98/100 |

## E4 · Worker event counters

Each row uses direct reads bracketing the worker interval. Reads can include other activity on the node. Read span bounds use the endpoints of both counter reads. The residual is generated minus emitted minus dropped. Separate counter reads need not be atomic. A measured zero records an explicit observation.

| Repetition | Shortest span (s) | Longest span (s) | Generated | Emitted | Dropped | Residual |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 40.288402 | 40.295691 | 0 | 0 | 0 | 0 |
| 2 | 40.293136 | 40.299785 | 0 | 0 | 0 | 0 |
| 3 | 40.292826 | 40.300544 | 0 | 0 | 0 | 0 |
| 4 | 40.295516 | 40.310804 | 0 | 0 | 0 | 0 |
| 5 | 40.294195 | 40.300343 | 0 | 0 | 0 | 0 |

## Reproducible records

[Deployments](deployments.csv) include archive hashes, profile observations, issuer checks and full-trial counters. [Requested names and UIDs](uids.csv) give the activation stages and separate E4 classifications. [Signed revisions](e4_reports.csv) include event-specific signing bounds and rejected checks. [Clock probes](clocks.csv) retain offset bounds on each boot. [Group estimates](estimates.csv) identify each contributing deployment. Raw container lifetimes are in the worker hold journals of the corresponding archives.
