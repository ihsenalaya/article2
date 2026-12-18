# B1-R2-20261218-C — event loss and the INCOMPLETE verdict of the signed report (R2.10)

Frozen protocol of the B1 series. It is written before any formal slot and quoted by the analysis.

## Questions

1. **Loss.** With the 1 MiB ring buffer of the agent (record of 296 B plus an 8 B header, 3 449 records), at which offered rate of file opens does the agent first lose events, and how many does it lose at each rate?
2. **Accounting.** Does ΔGenerated = ΔEmitted + ΔDropped hold in every slot, for the node-wide counters of the agent read before and after the load, with no agent restart? Does the signed report of the window agree with the counters (events processed = ΔEmitted, events lost = ΔDropped)?
3. **Verdicts.** Does the signed report go COMPLIANT (before the load) → INCOMPLETE (loss, no violation) → COMPLIANT (first window without new loss), each report carrying a valid signature and being rejected by the external verifier only through its completeness check? When a window holds both a lost event and a recorded violation, does the report keep VIOLATION and carry the loss in its payload?
4. **Excess.** Where do the extra opens counted in the historical trials come from (26 in the earlier series)? No flat subtraction is applied to any measurement of this series.

## Agent under test, and the agent of the earlier series

The agent archived with the submitted version replaced VIOLATION by INCOMPLETE whenever events were lost in the window (section 5.2 of the paper gives priority to an observed violation). The series runs the revision of the previous series (git `5161f7c6979f37245fca8cea7813a7b158d8e0fa`, instrumentation of S00/R00) plus one change (`b1-priority.patch`): when a violation was observed in the window it is kept, and the loss stays in `dropCount` and `eventsDroppedSinceLastEvidence` of the signed payload. A regression test (`TestEmitEvidence_ViolationKeepsPriorityOverEventLoss`) checks the verdict, the carried counters and the signature. The verifier is unchanged: `observation-completeness` fails only on INCOMPLETE and `authorized_and_compliant` requires `conform`.

Two arms, both pinned by digest and loaded from archives whose SHA-256 is frozen in `oci.json`:

| Arm | Agent | Image digest |
|---|---|---|
| `revision` | revision of E78 + priority patch | `sha256:9010d6c379bb18328447072243e474c70f1ed20b94589e438ddb7bced9dba3b4` |
| `unfixed` | the agent of E78 (no patch), reused unchanged | `sha256:e4008ec7bf67245cbe5b161124662904c2593c5b213bdd9bc0cc56b608bccac0` |

The `unfixed` arm only runs the mixed slot (below), to show on the same bench what the patch changes. Flags are identical in both arms: `--poll-interval=100ms --evidence-interval=30s --watch-revocation=false --worker-trust-validation=true`, one signed decision per Pod, enforcement mode `enforce`.

## Bench

One worker (worker A, Standard_D8s_v7, kernel 6.8.0-1064-azure, containerd 2.2.1) with its user space confined to **two vCPU** for the whole series. The guest kernel refuses to take CPUs offline (`echo 0 > cpuN/online` fails with an I/O error on this Hyper-V guest), so the two-vCPU bench is obtained by writing `0-1` to `cpuset.cpus` of the top-level slices (`init.scope`, `system.slice`, `user.slice`, `kubepods.slice`): every process of the node, the agent and the generator included, runs on CPUs 0 and 1 (SMT siblings; `nproc` = 2). Kernel threads and the BPF programs themselves are not confined, and the node API keeps reporting 8 CPUs. The pilot asserts the mask before every slot. At the end of the series the cpusets are written back to `0-7` and the effective masks are compared with their value before the series (restoration proof). The agent and its operator are taken back to their original templates and the runtime class is removed at the same time.

The ring buffer is the one compiled in the agent: map `events`, 1 MiB. The map is checked in every slot (`max_entries` 1 048 576 bytes).

## Slots

A slot is one fresh Pod (image of E5's Redis, `imagePullPolicy: Never`) authorised by a signed decision, with the same policy for every slot: executables allowed `/bin/sleep`, `/bin/touch`, `/bin/busybox` and the generator, every other program refused; files allowed by default except the fake credential file and the fake protected file of E6 (mounted read-only); no network. The target of the load is `/etc/hostname`, opened read-only.

The generator `rategen` (static C, one file, reproducible build, SHA-256 frozen in `images.json`) opens the target in a loop for 10 s at an offered rate (opens per second, or without pacing) and prints its number of attempts, failed opens and elapsed time. Around the load the series archives three signed reports of 30 s (`before`, `during`, `after`), each verified by the external verifier (`verify-evidence`), and the node counters of the agent read from the BPF map with `bpftool` before the load and once the loss has settled (explicit numbers, never null; a failed read makes the slot not evaluable). It also samples the CPU of the agent during the load.

Three kinds of slots:

| Kind | What it does | Slots |
|---|---|---:|
| **Ladder** | the generator under 10 offered rates, `revision` agent | 10 levels × 3 = 30 |
| **Mixed** | one open of the fake credential file (refused, a recorded violation) in the same counted interval as an unlimited load that loses events; `revision` arm, then `unfixed` arm | 3 + 3 = 6 |
| **Attribution** | the wrapper of the historical device (below), `revision` agent | 3 conditions × 3 = 9 |

Levels (offered opens per second): L1 100, L2 1 000, L3 10 000, L4 50 000, L5 100 000, L6 150 000, L7 200 000, L8 250 000, L9 400 000, L10 unlimited. L1–L3 are the low levels of the plan; L4–L9 were added after a development session (below) that placed the first loss between 100 000 and 250 000 opens per second and so left the interesting range empty in the first design (5 000, 20 000 and 50 000 as the only levels near it). The ladder is shuffled by a seed (`B1-R2-20261218/design-v1`) so that drift of the host does not follow the rate.

**Attribution** (R2.10, question 4). The historical device ran the generator from a shell wrapper in the Pod (`sh`, a gate loop, the generator, a `sleep` of 100 s) triggered by a gate file. Three conditions, each three times: **A1** the wrapper and generator without opening the target; **A2** 1 000 attempts on the target (100 per second for 10 s), gate created by `kubectl exec touch`; **A3** the same, gate created from the host, outside the measured cgroup. The agent's count of opens for the Pod is compared with a kernel-side trace of every `open`, `openat` and `openat2` system call of the node during the load, taken with `perf record -a --all-cgroups` and attributed by cgroup and by process name (the trace has no file path; it counts system calls, so the agent's opens and the other opens are compared as numbers, not by name). The difference is reported as measured and split between the generator, the `kubectl exec` chain and the container runtime.

**Mixed slot.** The forbidden open is made inside the counted interval, after the counters and the CPU sampler started and before the load; the load is unlimited, so the window holds a recorded violation and lost events. Expected verdict of the `during` window: VIOLATION under the `revision` arm; INCOMPLETE under the `unfixed` arm, which then shows the violation only in the next window.

### Expected verdict of a report

Computed from the report itself (`expected` in `b1model.py`): `loss` is `eventsDroppedSinceLastEvidence > 0`, `violation` is a non-zero denial counter in the Pod's behaviour since the Pod started.

| loss | violation | `revision` | `unfixed` |
|---|---|---|---|
| no | no | `conform` | `conform` |
| yes | no | `incomplete` | `incomplete` |
| no | yes | `violation` | `violation` |
| yes | yes | `violation` | `incomplete` |

Verifier: `valid` is true for `conform` and `violation`, false for `incomplete`; `authorized_and_compliant` is true only for `conform`. A report that does not match the table is a **finding**, not a reason to exclude the slot.

## Predictions

Written before any formal slot. P1: ΔGenerated = ΔEmitted + ΔDropped in every slot, with no restart of the agent. P2: the number of events processed in the report of the `during` window equals ΔEmitted, and the events lost reported equal ΔDropped. P3: the verdict of every report follows the table above; the `after` window returns to `conform` in every ladder slot. P4: the `unfixed` arm shows INCOMPLETE where the `revision` arm shows VIOLATION. No prediction is made on the exact threshold of the loss; the ladder locates it. A prediction that fails is reported as a finding.

## Number of trials

The loss at a given rate is the threshold of a mechanism (a reservation in the ring buffer fails or not), and the identity of the counters is exact in every slot, so the series is not a statistical sample. Three repetitions per level show whether the outcome is stable at that level (3 of 3 or 0 of 3); the levels are dense around the threshold (100 000, 150 000, 200 000, 250 000) so that the boundary is bracketed by a neighbour on each side, and the mixed case and the three attribution conditions are three trials each. The plan of the paper counted 40 initial trials; this design has **45 planned slots** (30 + 6 + 9) in eight units of at most six slots, with five calibration slots in front that are never counted. A smaller 64 KiB / 4 KiB ring buffer (five repetitions each in the plan, "if no loss occurs") is **not run**, because loss does occur with the 1 MiB buffer within the ladder.

## Classification, retries and completeness

A slot is `evaluable`, `non_evaluable` (a precondition or a witness failed: `generation_not_active`, `rules_not_confirmed`, `rules_not_effective`, `task_failed`, `operations_missing`, `witness_missing`, `slot_incomplete`, `export_missing`), `suspended` or `anomaly` (agent, Pod or worker replaced: holds the series). An unclassified audit error holds the series. A slot that is not evaluable is tried again, **at most twice more** (three attempts), all attempts kept; a position that is still not evaluable after that is completed by a documented complement under the same protocol (never dropped), so that **every one of the 45 positions has an evaluable slot at the end**. Criteria are never relaxed to obtain an evaluable slot.

The independent review (`review/check.py --complete`) recomputes every table from the archived files and fails if a position has no evaluable slot.

## Calibration

Five calibration slots (`pilot.csv`, never counted, kept) run first in the same reservation: an attribution slot (A2), a mixed slot under the `unfixed` agent (which proves the switch of agents), the lowest level, the second level and a mixed slot. They prove the whole path on the bench (stage, confine, decision, load, reports, counters, trace, audit, export) before the first formal slot.

## Disclosed deviations and limits

* **Two-vCPU emulation.** The CPUs are not offlined; user space is confined by cpusets (see Bench). Kernel work (the BPF programs run on the CPU of the process that opens the file, so they run on CPUs 0–1 as well) is thereby on the two CPUs, but interrupts and kernel threads may use the other six.
* **One enforcement mode.** The plan asked for `audit` in the attribution units. In the development session a Pod whose decision said `audit` still had its `sleep` refused by the exec rules, so the mode is not a variable of this series and every slot uses `enforce`.
* **Wrapper device and the denial window.** The wrapper of the attribution slots starts `sleep` in a tight loop while it waits for the gate; before the signed decision is active the policy rejects it, so these slots record exec denials (hundreds, in the development session) and their reports are VIOLATION; the table above accounts for this (the verdict follows the denial counter), and the count of opens is not affected. These slots are not evidence about the verdicts of the ladder.
* **The trace counts system calls, not paths** (`perf` on the worker has no path for `openat`; `bpftrace` is not installed on the worker and is not installed for this series). Attribution is by cgroup and thread name.
* **Counters.** Node-wide counters include the opens of the generator's execution chain (`kubectl exec`, container runtime); the audit reports them as `off_target_events` and does not subtract them from anything.
* **Development session.** One session on the same bench, on the same code before the freeze (about 45 minutes, 09:11–09:54 UTC on 2026-12-18), fixed the levels, the single mode, the confinement method and the defects above. Its outputs are not part of the results and are not published. Its figures are not used in the analysis.
* **Agent of the earlier series (`unfixed`)** is the archive of E78, unchanged; the patched agent is rebuilt from the same revision and instrumentation, with the same flags.
* Host clock source, lease, stop guard and archive sealing are those of the previous series of the campaign.
* **This is the third series of the design.** Series `B1-R2-20261218-A` (the same protocol and tooling, frozen and published as commit `ac7330aff`) reserved its lease at 10:20:41 UTC on 2026-12-18 but **never started a machine**: the link between the Windows host and WSL (needed to call the Azure CLI) failed for about ten minutes, which delayed the controller beyond the ten minutes the host-side script waits for a lease (`no lease`); the controller stopped at the binding step of the host script, before the start request. The four machines were verified deallocated and 80 s of lease were entered in the allowance ledger. Series `B1-R2-20261218-B` (commit `ff4a4e52f`) started its machines at 10:24 UTC and ran the first three calibration slots (a ladder slot at 100 and at 1 000 opens/s and the mixed case, all three evaluable with no finding: the mixed case kept VIOLATION in the window with loss); its fourth calibration slot, the attribution slot, was refused three times by the pilot because the calibration row asked for 1 000 opens per second where the plan of the attribution slots is 100 per second for 10 s (1 000 attempts). The defect was in the calibration roster only (the formal roster was correct); the series stopped as designed, the machines were restored and verified deallocated (12 min 52 s of lease entered in the ledger), and its calibration records are published. No formal slot ran in series A or B. A reservation is single-use, so this series has a new identifier. Changes since series B: the rate of the calibration attribution slot, the order of the calibration slots (the two paths no run has yet proven on the bench come first: the wrapper device with the kernel trace, then the agent of the earlier series), and a roster check that every row, calibration included, has the rate of its plan; the formal roster, the audit and the analysis did not change.

## Not performed ("non réalisé")

* The 64 KiB and 4 KiB buffers and more generator processes beyond the limit of the node (no need: loss occurs in the 1 MiB ladder).
* Several nodes, other kernels, other agent versions, concurrent Pods, a loaded control plane, other targets than `/etc/hostname`.
* A path-level trace of the opens (tool not available on the worker).

## Cost and publication

One reservation for the whole series (ceiling 4 h of lease and 4.50 USD; expected use about 3 h). Results are published after each unit; no archive is edited after it is sealed. The campaign cap (70 USD, 60 h cumulative, no GPU) applies.
