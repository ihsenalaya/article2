# A3 · Acquisition log

## Admission 20261219T064322Z-solo

The [first reservation](sessions/20261219T064322Z-solo/power.jsonl) stopped while preparing the two-CPU worker, before any Pod in either pilot or the main study. A write to take CPU 7 offline returned an I/O error. Linux still reported CPUs 0 through 7 online. A read of the Hyper-V channel targets showed at least one channel on every CPU. The observed counts on CPUs 0 to 7 were 14, 1, 2, 1, 1, 1, 1 and 1. The error by itself does not identify a kernel callback. The [Linux 6.8 Hyper-V code](https://github.com/torvalds/linux/blob/v6.8/drivers/hv/hv.c#L412-L452) prevents offlining a CPU targeted by an active channel. The [restored state](sessions/20261219T064322Z-solo/restored.json) records eight CPUs, a healthy baseline agent and removal of the temporary image.

The next admission saves channel assignments before hotplug and uses the [per-channel CPU interface](https://github.com/torvalds/linux/blob/v6.8/drivers/hv/vmbus_drv.c#L1500-L1594) to direct affected notifications to CPUs 0 and 1. The [worker procedure](cpu.py) keeps CPU 0 online, waits for reassignment, checks all readbacks, takes CPUs 7 through 2 offline and reverses the sequence on exit. Only hashes of channel paths are published. The controller checks the node's reported CPU capacity independently of Linux. The worker's eight-vCPU size, memory, original machine and guest kernel are unchanged. No formal position or pilot observation is assigned to the failed admission.

## First pilot of 20261219T064944Z-solo

The new procedure moved seven of 22 channel targets. Linux reported online CPUs 0 and 1 and Kubernetes reported capacity and allocatable CPU of two. The first one-Pod pilot, `a763edee7eca`, terminated normally. All five pilot log API reads returned HTTP 406 because the collector requested only text/plain. A valid retained worker log recorded generation 2 and agreed with the independently read policy. The enrollment code had incorrectly equated signed placement decision version 1 with policy generation 1. This pilot is excluded and retained in full.

Before retrying, the log reader was changed to accept the API's negotiated log format and check JSON before stopping its retries. For each new Pod, the expected policy generation is the current independently read, verified generation for that Pod UID and policy UID. The operator's observed generation, the readiness condition, the applied generation and the launcher's copy of all three observations must agree. Decision version 1 remains fixed. No latency or count criterion changed. The launcher and worker binaries were unchanged. The controller also verifies the time namespace and presence of the containerd creation notification. The controller records per-attempt source digests after this correction.

## Calibration and primary enrollment

The repeated one-Pod pilot `36e2c5127e50` and the 50-Pod pilot `53b2c09a2233` were each re-read from the closed archive before the first formal wave. All 51 UIDs had a matching API and CRI log on the first API read, a worker-side container creation notification, both task notifications, the cgroup creation and launcher execution records, the main entry, first check, policy readiness and release timestamps. The one-Pod case had generation 2. At 50 Pods, 49 had generation 1 and one had generation 2, all verified for their respective UIDs. The corrected test of current generation is necessary even within a single wave.

The [calibration record](sessions/20261219T064944Z-solo/calibrated.json) lists only the two accepted pilots. The [first formal controller revision](https://github.com/ihsenalaya/article2/tree/7e17432b65c223280f3dd0509e2db1d19f858001/campaigns/r1-r2-cpu-v2-20261209/experiments/A3/A3-R1-20261219) supersedes the pilot controller identified by the initial session admission. Each plan records the controller, verifier, pilot and worker source hashes. The measured workload, interval, observer clocks, launcher executable, cluster images and CPU configuration are identical to the accepted calibration. The pilot values do not enter the primary tables.

## Primary position 13, first attempt

The [initial attempt](sessions/20261219T064944Z-solo/attempts/98e3d0057212/) at the third 50-Pod series produced 50 launcher logs and 50 running workloads. The controller halted enrollment at the identity check before clearing the namespace. The archived [result](sessions/20261219T064944Z-solo/attempts/98e3d0057212/result.json) records the failed check. The Pod ending in `-001` has UID `49ee8f5f-9275-48e3-a553-b17405b51bd5`. The two observations identify the same policy UID `5b8c8912-8e5f-495d-87af-cfc7dfdf89d3`.

| Event for this Pod | Generation | Worker RAW ns |
| --- | ---: | ---: |
| Readiness recorded by launcher, empty binding UID | 1 | 988484108303 |
| First check | 1 | 990066046531 |
| Release decision on the first query | 1 | 990103148621 |
| Readiness observed in the later policy with matching Pod binding | 2 | 998693430465 |

The [launcher's readiness check](launcher/main.go) requires the applied generation and the condition generation to match the policy read in that query. The release record shows agreement at generation 1 and a margin of 1,619.040318 ms against that generation. The generation 2 readiness timestamp is 8,590.281844 ms after the release decision. A margin computed by substituting that later timestamp would mix generations. The observation prevents a claim of release after **UID-bound** readiness across every attempted start. It does not time the binding update itself or establish the state of enforcement. The trial used audit mode.

The entire wave was retained and the [retry](sessions/20261219T064944Z-solo/attempts/98e3d0057212/restart.json) authorized with new UIDs, the same controller, launcher, cluster configuration and criteria. The other 49 observations stay with that attempt. The reason is the identity discrepancy, independent of the duration. See [the separate ledger](results/superseded.csv) for the launcher observations and later snapshots.

## Primary position 13, second attempt

The [second attempt](sessions/20261219T064944Z-solo/attempts/018d3b54a2ea/) also has 50 matching log copies. For the Pod ending in `-000` (UID `7733d50f-f11a-4465-ac97-dbe320770a50`), the launcher reported an empty binding UID, policy generation 1, readiness at 1108361274235 ns and release at 1110017963533 ns. The later generation 2 readiness at 1118389699063 ns is 8,371.735530 ms after release. These observations refer to policy UID `9a5ad3b7-8b1d-4514-90c0-94c6bd983fb4`. Again 49 other records agree. The same decision rule led to another complete retry.

A selection check was added after the two discrepancies. [Supplementary extraction](supplement.py) preserves the raw JSON fields of all superseded main attempts with the later policy snapshots side by side. [Sensitivity analysis](sensitivity.py) calculates each margin exclusively against readiness recorded by the launcher. It compares the preplanned selection with the first attempt at each slot, every primary attempt and the subset of concordant logs across all primary attempts. The latter requires matching Pod and policy identities, binding, generation, timestamp and log copies in the worker clock domain. The extra rows remain outside the registered 305. The [comparison](results/sensitivity.csv) is descriptive. Combining retries gives extra weight to positions that required more attempts.

## Completion and release

The third attempt at position 13, [76ea794e7e07](sessions/20261219T064944Z-solo/attempts/76ea794e7e07/), met the binding, log and generation checks for all 50 UIDs. Positions 14 and 15 then completed on their first attempts. All 17 primary attempts have the same four source digests in their plans. The formal acquisition scripts were unchanged throughout. Changes to stage summaries, the supplementary populations and the figure concern offline analysis only.

The [enrollment checkpoint](checkpoints/through-15.csv) records 15 complete waves, 305 separate UID checks, 305 matched log pairs and 305 decompositions. Of 457 starts in total, 52 were pilots, 100 were superseded primary starts and 305 were retained primary starts. Every attempt has its own archived observations. The [power journal](sessions/20261219T064944Z-solo/power.jsonl) records both holds and successful resumption. A hold remains part of the history after recovery.

The [limit](sessions/20261219T064944Z-solo/cpu-limit.json) and [reverse operation](sessions/20261219T064944Z-solo/cpu-restore.json) match on all 22 assignments. The [restored state](sessions/20261219T064944Z-solo/restored.json) records eight online and allocatable CPUs, the original agent template and image, a healthy agent and removal of the temporary launcher. All temporary namespaces were cleared. The pilot, control plane and worker A were confirmed deallocated at 07:15:52 UTC on 19 December 2026. Worker B remained deallocated throughout both reservations.
