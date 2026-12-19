# D1 functional comparison after Pod recreation

**All 40 replacements changed the Pod UID, container ID and local cgroup identity. All 80 permitted reads returned the expected 34 bytes.** RuntimeGuard's controller rejected all 40 policies in its arm because the decision ledger update exceeded the ConfigMap size limit. Tetragon's observer was enabled and every read in its arm had a corresponding event. These observations answer the functional question. The original R2.7 question about protection at startup remains open.

[Plan](PLAN.md) · [Pairs](results/pairs.csv) · [Individual observations](results/states.csv) · [Counts](results/counts.csv) · [PDF](results/summary.pdf) · [Reproduction](REPRODUCE.md)

![Functional comparison for the forty replacements](results/summary.svg)

## Which observations count

| Tool | Replacement | Identity changed | Both reads correct | Both policy checks met | Both reports linked | Events for both Pods |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| RuntimeGuard | A → A | 10/10 | 10/10 | 0/10 | 0/10 | — |
| RuntimeGuard | A → B | 10/10 | 10/10 | 0/10 | 0/10 | — |
| Tetragon | A → A | 10/10 | 10/10 | 10/10 | — | 10/10 |
| Tetragon | A → B | 10/10 | 10/10 | 10/10 | — | 10/10 |

A dash marks an inapplicable check. The policy columns use each tool's own semantics. RuntimeGuard requires an active verified policy of the applied generation. Tetragon requires an enabled observer around the operation on the assigned worker. The latter provides telemetry only. These columns cannot rank enforcement.

Each pair consists of an original Pod on A and a fresh same-name Pod on A or B, with identical labels and a common immutable public fixture. Kubernetes and worker records identify 80 distinct study Pods and containers. The collector confirmed retirement between states. After a minimum wait of 40 seconds per state, the collector selected the first structurally complete policy observation. The pilot VM requested one read of `/proof/d1-allowed.txt` per Pod. It checked the exit code and the bytes returned. The [fixed roster](roster.csv) is complete. There were no replacements selected on the basis of a result.

The four cells ran sequentially, with ten pairs in a shared batch per cell. They share cluster history and measurement conditions. The reported counts are descriptive. No independence, causal effect of placement, startup duration or relative protection is inferred. The archive reconciliation, one technical hold before workloads and one calibration pair per tool are excluded. [Acquisition notes](ACQUISITION.md) and [attempt history](results/attempts.csv) preserve them separately.

## RuntimeGuard

The two batches cover [same-worker replacements](sessions/20261219T092550Z-split/attempts/032804ecaee0) and [cross-worker replacements](sessions/20261219T092550Z-split/attempts/3be2888fbc1b). The manager and agent images stayed at the QCPU baseline. All 40 observed policies used audit mode. All 40 reports had valid signatures for their pinned worker keys, the expected Pod identity and the expected generation. Each agent reported an `authorized` state. The signed reports were sampled **before** the reads. They cannot attribute the subsequent reads to the policy.

The controller rejected each of the 40 policies. In every case, the `Verified` condition reported `ReplayDetected` with the following message.

```text
update decision ledger: ConfigMap "runtime-guard-decision-ledger" is invalid: []: Too long: must have at most 1048576 bytes
```

All 40 issuance records have distinct SHA-256 digests and decision UIDs. Each receipt names the new Pod UID. The message documents a failed ledger write at the ConfigMap size limit. The reason label alone does not demonstrate a repeated decision. The same condition occurred in both calibration states and in all original Pods. There is no basis to attribute it to recreation or worker choice. The study left the decision ledger intact. The exercise therefore cannot describe RuntimeGuard with verified, active policies. The controller and agent observations are retained side by side in [runtimeguard.csv](results/runtimeguard.csv).

All 40 applied lists included the measured container cgroup and one other cgroup. The signed report named one of the two in all 40 states. It named the measured container in 25 states. The other 15 matched neither the measured leaf nor its recorded parent. The following repetitions identify each difference. They remain in every denominator.

| Placement | Original Pod | Replacement |
| --- | --- | --- |
| A → A | 01, 02, 04, 06, 09 | 05, 07, 09, 10 |
| A → B | 06, 08, 10 | 02, 03, 06 |

These checks distinguish the Pod identity, the cgroup named in a report, the set listed by the agent and the full report-to-policy link. The last check additionally requires a verified active policy, matching placement, derivation and report hashes, expected references and agent digest. Zero of the 20 RuntimeGuard pairs met it.

## Tetragon

The 1.7.1 chart ran on both workers with the operator on the control plane. RuntimeGuard stayed installed without a study placement for these Pods. Each batch used one namespaced, label-scoped observation policy for the public marker. The policy UID remained fixed through replacement. Both exporters were ready with unchanged container IDs and restart counts at all three inventory points in each batch. The [A → A](sessions/20261219T092550Z-split/attempts/a706cdfc85d0) and [A → B](sessions/20261219T092550Z-split/attempts/2f352983cf42) series are separate.

A matching event identified the worker, policy, namespace, Pod name and UID, workload container ID and the `file_open` hook. The replay additionally checked the Post action, `/bin/cat`, its argument and the exact file path. Each of the 40 states had one distinct matching execution ID. Multiple exported rows for one execution count once.

| Placement | Read commands | Matching lines in the post-read query | Matching lines in the follow stream | Executions seen in both |
| --- | ---: | ---: | ---: | ---: |
| A → A | 20 | 1,660 | 22,878 | 20 |
| A → B | 20 | 2,402 | 21,207 | 20 |
| Total | 40 | 4,062 | 44,085 | 40 |

The [per-Pod reconciliation](results/stream_checks.csv) finds every post-read row in the supplementary capture, with multiplicity. The 40,023 additional rows do not change the execution count. The two collection methods differ substantially in line volume. The observations do not identify the reason for this difference or establish how many kernel events occurred. The [event index](results/tetragon_events.csv) covers the original queries. Both captures are retained in each study folder. The 65 s follow client stopped at its scheduled time in all four captures.

## Timing and closure

One reservation covered the existing Azure pilot, control plane and two 8-vCPU workers. The QCPU probes ran from the pilot over the private network at admission, readmission, before, during and after each of six batches including calibration, and at closure. [Clock replay](results/clocks.csv) found 1,008 usable exchanges out of 1,008 in 42 worker bursts. The widest selected worker-minus-pilot monotonic offset interval was 403,406 ns. The corresponding maximum width for the separately selected realtime exchanges was 403,278 ns. The interval endpoints apply at the individual exchanges. They are not timing guarantees for arbitrary events. Each worker sampled its local cgroup with CLOCK_MONOTONIC. Study snapshot eligibility used the supervisor's local monotonic clock, with observed delays from 40.125 to 43.938 s at the start of the selected poll. The joins use identity fields and command receipts only.

[Restoration](sessions/20261219T092550Z-split/restored.json) confirmed the admitted Kubernetes baseline, removal of the temporary namespaces, removal of the 15 chart resources and the two newly created policy definitions, and the cleanup of the staged scripts. The images imported on B remain available in the local cache. Restoration covers the recorded Kubernetes resources and staging directories. It does not certify byte-for-byte host filesystem equality. The [power journal](sessions/20261219T092550Z-split/power.jsonl) confirms all four VM roles deallocated and the reservation released on 19 December at 09:51:20 UTC. The reservation lasted 1,530.085 s at an aggregate reference rate of USD 1.588 per hour. This gives an estimated USD 0.675 of VM compute, excluding persistent resources.

## Scope for the reviewer response

The results document successful same-name replacement and continued availability of a permitted read under the measured conditions. They also document a controller ledger error and a distinction between Pod identity and container attribution. The study contains no test of prohibited operations or access during startup. The [closure record](results/closure.json) assigns zero trials to the full security protocol. A claim of protection at startup, equivalent enforcement or comparative superiority would exceed the observations.
