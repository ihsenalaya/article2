# S-063 · post-deletion cleanup failure

**Stop condition met.** No new start after S-063. The [ledger](ledger.jsonl) ends in hold, with no sealed or verified transition for this slot. The [first manifest](records/S-063/SHA256SUMS) and [supplement](records/S-063/supplement.sha256) are separate. The observed effect still counts under the [pre-existing analysis rule](../../../protocol/S00-R1-20261216/VALIDATION.md).

## Reconstruction

The [slot](records/S-063/slot.json) ran the derivative in S2. UID f0da8428-093e-4db9-b9df-7ad5d7ceb41b had a level-3 Pod parent 48218, sandbox 48297, launcher 48376 and probe 48455. The [cgroup paths](records/S-063/trace-end.json), [container status](records/S-063/status.json), [identity](records/S-063/identity.json) and [active configuration](records/S-063/maps-active.json) distinguish the four IDs. The probe PID was 108232. The [call table](analysis/S-063/calls.csv) includes per-call host TIDs.

| Worker CLOCK_MONOTONIC in ns | Observation |
|---:|---|
| 4752367944000 | Launcher exit |
| 4753141969000 | Application cgroup creation |
| 4753163617000 | Application exec |
| 4753164977000 | First connect |
| 4753332603701 to 4753332631826 | Generation 2 plan applied to 48455 |
| 4756937912312 to 4756953476630 | Application-bound map read |
| 4765331441676 | Resolver reports only the parent 48218 |
| 4765337938043 to 4765337962139 | Successful plan on 48218 |
| 4782317387266 | First post-clean read |
| 4798625286210 | Second read, 16.308 s after the first |
| 4951120899822 | Final read, 168.804 s after the first |

See the [clock intervals](analysis/S-063/timeline.csv), [agent retirement log](records/S-063/post-clean.log) and [three map comparisons](analysis/sc09.json). The agent log at 08:22:10.474 UTC reports a resource-version conflict while annotating the Pod. The same poll revoked only 48297. At 08:22:18.451 UTC it reported retirement complete. The [final read](records/S-063/final-state.json) still shows one file and nine network rules for 48218, with the namespace, policy and Pod hierarchy gone, unchanged agent container, no restart and the same map IDs. The [restored deployment](restore-check.json) has different map IDs. Its clean state cannot certify SC09 for S-063.

The experiment measured nine independently received forbidden markers from pre-activation connects, 491 subsequent kernel denials and 500 allowed receipts. No post-activation forbidden receipt was observed. The later conflict does not explain the earlier nine receipts. Residual keys do not demonstrate continued access by a vanished Pod.

## Mechanism and candidate

The [first change](fixes/main.diff) accumulates IDs when the live tracked entry is committed. A successful ApplyPlan can precede a failure in markPolicyEnforcementReady. On this path the loop continues before cleanupHistory runs. The just-programmed parent was absent from the previous successful snapshot. Normal revocation and retired-ID cleanup both missed it. The completion log covered only recorded IDs.

[Commit 378ab8a](https://github.com/ihsenalaya/article2/commit/378ab8a23f63c6e977f6d82eb2d64b5e846d8941) adds a separate [failed-plan journal](followup/failed.go.in) to the derivative. The [incremental diff](followup/main.diff) records only the affected prefix in error paths, including a potentially partial write. A subsequent successful poll folds the same UID into cleanup history. With no successful retry, cleanup waits until the UID is untracked, the old Pod is absent or replaced and the cgroup tree no longer contains any relevant ID. Uncertain API results and failed cleanup defer the operation. The journal is in process memory. A crash can lose it. The tree walk cannot exclude an ID reassignment after the check.

The [tests](followup/failed_test.go.in) replay the observed ID sequence and deletion without a successful retry, including UID separation and retry after failure. The [build log](followup/build.log) includes a deliberately injected permission error. These are unit checks with a simulated lookup. They do not reproduce the Kubernetes race on Azure. No active grant, map-writing logic, readiness condition, signed field, OCI hook, workload or launch parameter changes in the candidate. Extra bookkeeping may affect timing. Verify operational comparability again before use.

| Agent image in ghcr.io/ihsenalaya/runtimeguard-qcpu-agent | SHA-256 manifest |
|---|---|
| Archived instrumented agent, commissioning only | cfe46a2727329026aaff0f0f2f12816c8743e1abee95d0278313cfe7eb6b38b7 |
| v1.0.0 + leaf-cleanup-only, Q2 formal reference | df9196d6013fbbbb98c23fca38e5f4ac3b9fa9d346bc2f390f692740eacd94db |
| Revision, Q2 formal | 427211f3654d78208b95f17205b96b5fb5de054a53f2ca035ca64b4e48f74010 |
| Follow-up candidate, never deployed | 6843263bd22c8da29641a668b6ddcdfb2405c3e79a2e7f3c76b7c395303edb1f |

The [candidate tag](followup/image.txt) and [retrieved manifest](followup/remote.manifest) are distinct. The original v1.0.0 tag still resolves to bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4. From this directory in a full Git clone with that tag, Go 1.27.5 and cached dependencies, run `bash followup/rebuild.sh` to validate both diffs and binary hashes against the [repeat build](followup/rebuild.log). The Docker image configuration hash, executable SHA-256 and registry manifest digest identify different objects.

## Remaining gate

The original reservation is closed. Even 120 starts at the optimistic planned 45 seconds each need 90 minutes before requalification and export. Under 53 minutes remained at release before the cutoff for new starts. An independent, separately authorized series must first exercise a real readiness conflict and deletion with and without a later success, inspect the parent and all former leaves, repeat SC01–SC09 as applicable and the four combinations, compare S2 transition ordering and timing, verify TQ1, witnesses, D–P–T and loss counters, then freeze new digests. Suspend on any change compromising the comparison. Keep this series intact. Do not append starts with the new agent or reuse the 57 unused positions as a continuation across versions.
