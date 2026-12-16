# S00-R1-20261216 · Startup qualification in progress

The author accepted T and approved the [S plan](../../../protocol/S00-R1-20261216/README.md) for three CPU VMs with a 180 minute cap including deallocation. No formal run is eligible before qualification. The repository records each commissioning attempt separately. Time and identity controls use TQ1 and a public-only verifier. The pilot observes the two TCP endpoints independently.

- Pilot 01 stopped before Pod creation on a duplicate local argument.
- Pilot 02 established provisional enforcement. The application could not start because runc needed to reopen /dev/null. The signed fixture now explicitly permits that file in both versions. The target ports are unchanged. A missing import in local error handling was fixed.
- Pilot 03 recorded seven interrupted calls on the permitted port, all retained. Subsequent probe processes use the same Go setting in both arms to suppress asynchronous preemption. The causal contribution of the Go scheduler is unconfirmed.
- Pilots 04 and 05 cover the revised S2 and S1 respectively. The signed external appraisals and timing anchors are included.

The public trace views exclude unrelated syscalls and process memory addresses. Original private trace hashes and the exact prefiltering manifests, when present, are retained. The encrypted signed placement tokens remain separate. The issuer, detached signature verification and policy binding must be checked before interpreting results.

## Stop after pilot 07 · 16 December

The first checkout of the bank ended with **zero formal starts**. No rows from this acquisition belong in S3. [Replayed pilots](analysis/pilots.csv) · [Call cadence](analysis/cadence.csv) · [Residual map entries](analysis/residue.json) · [Restoration](restored.json) · [Azure states](status.json).

Pilot 04 showed a collector defect. The active P, T and maps snapshot covered the sandbox. The application leaf 9996 appears later in the [policy watch](calibration/pilot-04/policy.jsonl) at resource version 28319. Its provisional denial and activation precede exec. The aggregate signed report by itself does not attribute any operation to the application. Pilot 05 covers the revised S1. Pilot 06 started while the controller was still acquiring its lease, with 500 forbidden receipts and no subsequent activation observed for this application. The readiness check now requires an elected controller with workers running.

Pilot 07 ran the archived S1 arm with an elected controller. The witness observed 40 forbidden receipts initiated before activation and 460 subsequent kernel denials. After deletion the [retirement log](calibration/pilot-07/retirement.log) shows tracked IDs moving from 12761 and 12840 to 12761 alone, then to parent 12682. The archived agent overwrote the tracked list on refresh and revoked only the parent. Three reads over 36 seconds found nine network rules and one file rule on each former leaf. The agent identity was unchanged. This failed the cleanup gate. No further slot ran in this acquisition. The dedicated runtime was removed and the original containerd hash restored before deallocation. The [offline replay](replay_cleanup.sh) exercises the corrected revision on a fake writer. Its success cannot qualify the archived implementation.

SC01 and SC02 shared a held leaf. A trusted probe received EPERM under the provisional override and no application executed. The missing decision led to a real hook timeout and failure (SC05). SC03 reached both ports 500 times per port. The first SC04 witness was not ready before creation and its retry confirmed no execution while agent IPC was unavailable. SC06 does not apply. SC07 markers surround completed acquisitions. SC08 has offline tests only in this acquisition. SC09 failed on the archived version. No inference about signed application counters follows from these controls.

![Pilot 07 timeline](analysis/pilot-07.png)

Run python3 -B analyze.py in a fresh output directory supplied as its argument, then python3 -B figure.py with the same argument. Python requires cryptography and matplotlib. The independent replayer uses the prior T oracle. It checks all four collected signed T specimens including the premature specimen, without treating signature validity as temporal eligibility. Legacy call phases use local userspace start timestamps. The corrected requalification must use kernel entry and explicitly reject incomplete joins.
