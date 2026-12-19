# D1 · Functional observations after Pod recreation

[Report](REPORT.md) · [40 pairs](results/pairs.csv) · [80 states](results/states.csv) · [Figure](results/summary.pdf) · [Raw records](sessions) · [Reproduction](REPRODUCE.md)

The 19 December 2026 run completed all 40 approved functional pairs on the existing CPU VMs. All identities changed as planned and all 80 permitted reads returned the expected bytes. The RuntimeGuard controller could not update its decision ledger in any of its 40 states. Tetragon recorded a matching execution in all 40 of its states. These observations cannot establish protection during startup. The full R2.7 protocol remains open.

The [plan](PLAN.md) was published in [06d0e89](https://github.com/ihsenalaya/article2/tree/06d0e899bd045351918d56855583fd7f133e7da8/campaigns/r1-r2-cpu-v2-20261209/experiments/D1/D1-20261219) before acquisition. [Acquisition notes](ACQUISITION.md) describe the admission correction and supplementary stream checks. The [historical reconciliation](https://github.com/ihsenalaya/article2/tree/f9e82fa3420700a10900fae8246988f55cfa0970/campaigns/r1-r2-cpu-v2-20261209/experiments/D1/D1-20261219) below is independent.

## Archive review for R2.7

**No revised trial can be credited from the archived data.** This archive review reconciles historical records and the identities of the pilot Pods. The historical benchmark, calibration on 9 December and subsequent observations have different purposes and cannot be pooled into a new comparison of RuntimeGuard and Tetragon.

| Source | What can be verified | Revised D1 credit |
| --- | --- | ---: |
| [Historical D1](archive/historical.csv) | Ten raw and processed pairs match by Pod name and UID. Twenty distinct UIDs were recorded in audit mode. | 0 |
| [Pilot identities](archive/pilot_pods.csv) and [transitions](archive/pilot_transitions.csv) | Three Pods per tool followed A, A, B on 9 December. The middle Pod of each sequence is shared between its two transitions. | 0 |
| [S agent records](archive/agent_versions.csv) | Sixty baseline and sixty revision starts. Each observed agent image matches its corresponding effective reference. The two images differ from the E4-ID agent. | 0 |
| [E4-ID](archive/E4_identity.csv) | Eighty observed pairs, including forty same-name replacements. No Tetragon arm. | 0 |

### Pilot comparability

Each of the six Kubernetes identity records matches its local container and cgroup record by Pod UID, worker, container ID, path and cgroup number. In both tool sessions the Pod name and namespace remained constant within that tool. Both tools used the same application image digest. Cgroup numbers are interpreted locally on the worker. The [archived pilot](../../../azure/qualification-20261209/recreation-20261209T1808Z/README.md) records different initialization procedures for the 34-byte fixture. These data cannot support a ranking of the tools. The six records describe four adjacent transitions, without implying four independent trials.

### Scope of the E4-ID evidence

Of the 80 study pairs, 53 have complete report-to-policy linkage. All 27 remaining pairs already showed disagreement at the first state and again at the second. Seven are restarts and 20 belong to the descriptive cross-worker group. They cannot establish that the identity transition caused the disagreement. The [original study](../../E4/E4-ID-20261219/REPORT.md) retains all the outcomes. This reader reconciles the recorded identity and linkage checks against the published tables. It does not recompute the signatures or infer any effect on access.

The S series is relevant context for the startup environment. The inventory reads the [effective baseline image](../../S/S00-R4-20261216-H/leaf.json) and checks it against the per-start records. Presence of an earlier successful series on a different agent does not qualify the later agent on both workers.

### Reproduce the archive review

The reference is [commit 58580e0](https://github.com/ihsenalaya/article2/tree/58580e00f2810fcf4a3657b6cdac1ab322d883c4). The [inventory](archive/inputs.csv) gives SHA-256 digests of all 148 source files. Run the following in this directory with Python 3.12 and Git in a checkout containing those Git objects. No cluster or cloud access is needed.

```sh
python -B archive_review.py
python -B -m unittest -q
```

With only the source files available locally, use `python -B archive_review.py --checkout ROOT` and set `D1_INPUT_CHECKOUT` to the same checkout root before the tests. The reader checks the seven generated files byte for byte. To save a new set instead, add `--write PATH` for a new directory. The [summary](archive/summary.json) separates historical counts from revised trial credit.
