# P · Validation of published policies and revocation by status

Azure CPU lab, 15 December 2026 · [Frozen roster and criteria](../../../protocol/P00-R1-20261215/README.md) · [Raw records](records) · [Per-trial results](analysis/trials.csv) · [Offline reproduction](reproduce.sh)

**36 of 40 planned trials met the strict initial conditions. All 36 showed the expected behavior.** The other four also matched on the tracked cgroups, but unrelated rules were present at baseline. All four are retained and flagged. This run covers policy interventions and in-place withdrawal on one worker. It cannot establish behavior after Pod deletion or cgroup ID reuse.

![TCP receipt, kernel denial, independent rejection and clean-table counts by intervention](analysis/policy-outcomes.png)

[Vector figure](analysis/policy-outcomes.svg) · [Print PDF](analysis/policy-outcomes.pdf) · [Counts](analysis/counts.csv) · [Descriptive Wilson intervals](analysis/proportions.csv)

## Scope and accounting

| Single change | Planned | Started | Sealed | Target matches | Strict conclusive and matching | Flagged | Post-change TCP receipt | TCP EPERM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Append /bin/true to the published policy | 10 | 10 | 10 | 10 | 9 | 1 | 0 | 10 |
| Change published enforcement to audit | 10 | 10 | 10 | 10 | 9 | 1 | 0 | 10 |
| Change one published hash | 10 | 10 | 10 | 10 | 9 | 1 | 10 | 0 |
| Change the decision status to revoked | 10 | 10 | 10 | 10 | 9 | 1 | 0 | 10 |
| Total | 40 | 40 | 40 | 40 | 36 | 4 | 10 | 30 |

For each case, ten tracked outcomes are interpretable and one is excluded from the strict analysis. Each case had zero contrary outcomes, missing records, timeouts, replacements or resumed trials. The [ledger](ledger.jsonl) retains all 80 start and seal entries in planned order. The [calibration](calibration/check-01) used a repeated positive TCP control without intervention and contributes zero slots. Status withdrawal is counted once across R2.1 and the shared R2.2 case 2. The nominal 95% Wilson intervals describe these repetitions on one host. They do not measure variation across independent machines.

## What each observer saw

The placement decision D, published policy P and signed evidence T have distinct roles. Each baseline had a valid, authorized report and a successful, uniquely marked connection to the independent pilot. The pilot paired each T with the same workload UID and policy generation. Both verifier flags must be true to accept a grant. All 40 post-change appraisals failed validity. Signatures and generation checks remained intact.

- **Rule and mode.** The worker rejected both changes. For 20 Pods the two tracked cgroups each lost explicit grants and had the enforced denial override set. All ten attempts to execute the added path also returned EPERM with a signed denial counter. T reported `unknown`, with `authorization-state-present` failing. The published audit setting in the mode case did not disable kernel enforcement.
- **Hash.** Five decision hashes and five policy hashes changed, one leading digit per trial. Each report preserved the original derived hashes. Only the corresponding `decision-hash` or `policy-hash` check failed. The published inconsistency left local rules active. All ten connections succeeded with pilot receipt, and all ten reports had `authorized_and_compliant=true` with `valid=false`. A consumer relying on the authorization flag alone would accept these mismatches.
- **Status.** The decision object remained present. The operator republished P as rejected in audit mode with empty binding and derivation. The worker enforced denial on both cgroups. T preserved the prior decision reference and hashes and reported `revoked` for the same UID. Checking it against the rewritten P failed `decision-id`, `decision-hash` and `policy-hash`. This is a binding discrepancy after withdrawal. The signed revocation remains independently visible.

For each of the 30 blocked connections, the worker recorded successful invalidation on both IDs before the local attempt began. The client received EPERM, signed evidence recorded a connection denial and the pilot saw no matching receipt. External control connections succeeded before and after the intervention and again at least ten seconds after the final attempt. These conclusions combine [map snapshots, client returns, counters and receiver logs](records/P-001). There is no continuous per-syscall kernel event trace. No latency or throughput estimate is derived.

## Operational exceptions

[The amendment after block 1](AMENDMENT.md) records the deviation. During calibration teardown the agent switched to a parent cgroup before disappearance. Two leaf IDs retained rules. P-001 through P-004 had unrelated entries at baseline, including an additional key from P-003 in P-004. No active target ID overlapped those unrelated keys. These four observations cannot establish the clean-table condition.

P-005 through P-040 each had an [idle check](between) and a verified empty set of linked rule tables. The worker-A agent required a restart before P-005, P-006, P-016, P-019, P-027, P-031, P-034 and P-038. These restarts used the same binary between trials and preserved the worker boot. Follow up on cleanup of retired leaf IDs before studying deletion or ID reuse. The restart procedure does not fix that defect.

Readiness updates encountered Kubernetes object-version conflicts in P-013 and P-014. The agent also logged initial denials before the verified baseline in P-013. Those setup events remain in the timing table and are excluded from the count of post-change invalidations. All affected trials reached a verified baseline and recorded a successful connection before intervention.

## Measurement and integrity

The [environment](enrolled.json) used worker A on Linux 6.8.0-1064-azure with containerd 2.2.1 and Kubernetes 1.30.14. The pilot ran 6.8.0-1077-azure and the control plane ran 6.8.0-1074-azure. [Image digests](images.json) identify the agent built from [43105da](https://github.com/ihsenalaya/article2/commit/43105da7c55687f14b230478b402da240d2cc180). Worker trust validation was enabled, with 1 s polling and a 2 s evidence interval. Each trial used one fresh Pod, the same running container and witness PID across the change, and two tracked cgroups. Across all trials there were 40 distinct UIDs and 80 distinct cgroup IDs.

The [signed journal replay](analysis/reports.csv) verified 282 reports against the previously pinned [worker key](../../../qcpu/cloud/records/run-02/runtimeguard-worker-a/public.hex). The sequence and previous digest were checked within each trial. The maximum reported drop count was zero. Offline verification reproduced all 80 selected pilot verdicts at their original appraisal times. The archive retains sanitized decisions with token digests, policy and evidence watches, public keys, filtered agent logs, controls and raw clock exchanges. It omits credentials and signed placement tokens.

[TQ1](../../../qcpu/timing/README.md) provides the timing criteria. Local ordering uses CLOCK_MONOTONIC on the same worker boot. The private pilot observed 54,820 of 54,820 [clock exchanges](analysis/clocks.json). The [event table](analysis/events.csv) bounds worker operations on the pilot clock using bracketing observations. Each width includes the operation duration and mapping uncertainty. All 352 intervals were bounded. Of these, 351 met the 50 ms budget.

Only the pre-intervention map snapshot in P-022 exceeded the budget (50.013549 ms). Its cross-host ordering remains indeterminate at this resolution. The other intervals support coarse ordering only when disjoint. No 2 ms cross-host ordering is claimed. These limits leave the worker-local ordering and the independent receipt checks intact.

After checksum verification, the [original QCPU deployment settings](restored.json) were restored and the idle worker had empty explicit rule tables. The [three launched VMs](start.txt) were [deallocated](power.json). A [separate power-state check](release.json) at 2026-12-15T20:16:13 UTC found all four CPU VMs deallocated. Worker B was outside the launch set. The approximate compute cost was USD 0.43 using launch-to-release intervals and [9 December retail rates](../../../azure/preflight-20261209T110802Z/cost-scope.json). This estimate excludes storage, network and discounts.

## Reproduce the analysis

From the repository root on Linux amd64, use Go 1.27.5, Python 3.10.12 and Matplotlib 3.10.9. Preserve LF endings on checkout. The Go module cache must be populated or accessible for the first build.

```sh
bash campaigns/r1-r2-cpu-v2-20261209/experiments/P/P00-R1-20261215/reproduce.sh
```

The script verifies the two manifests and roster, rebuilds the verifier and client, checks their digests, runs the loopback smoke test and seven replay controls, and regenerates tables and figures in a temporary directory. It compares all reconstructed CSV and JSON files byte for byte. Graphics are regenerated for inspection. No cluster access or new experimental run is required. The acquisition programs depend on private lab configuration and are excluded from this offline command.
