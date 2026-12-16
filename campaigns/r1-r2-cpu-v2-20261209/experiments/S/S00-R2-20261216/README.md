# RuntimeGuard S00-R2-20261216 · qualification interrupted

**Blocked, 0/4 pilots, 0/120 formal starts.** No formal freeze or ledger exists. The following observations cannot establish the S1/S2 effects for R1.3, R2.3 or R2.8. The [historical study](../S00-R1-20261216-Q2/README.md) remains separate. No trial was transferred, replaced or discarded.

[Design](../../../protocol/S00-R2-20261216/README.md) · [Manifest](../../../protocol/S00-R2-20261216/manifest.json) · [Roster](../../../protocol/S00-R2-20261216/slots.csv) · [Control results](audit/results/controls.csv) · [All fixtures](audit/results/fixtures.csv) · [Call-level diagnostic](audit/results/joins.csv) · [Summary](audit/results/summary.json) · [Incident](audit/incident.json) · [Integrity](SHA256SUMS)

## Scope and versions

The offline design records the proposal at preparation time. The [reservation](reservation.json) applies to this session only. Protocol and collectors were published at 3f09daf, the initial session tools at 4e0878b and the pre-creation scheduling variant at 4991a0a. The [baseline override](leaf.json) identifies **v1.0.0 + leaf-cleanup-only (failed-plan journal)**. It is a derivative, with common instrumentation and the [cleanup follow-up](../S00-R1-20261216-Q2/followup/main.diff). The original tag, pilot 07 and Q2 remain intact. [Registry verification](registry.json), [images](images.json), [node checks](enrolled.json) and each Pod's agent-before.json identify the actual builds. Only the revision controls and the baseline diagnostic fixtures ran. S2 startup comparability remains unverified.

An [initial map read](initial-recheck.json) returned status 1 before enrolment. Its precise cause is unknown. The existing original agent reported one restart. The successful pre-enrolment reread showed three expected LSM links, no rules and no configurations. No restart was requested to clear maps. All four controls and all 38 diagnostic fixtures had zero in-trial restarts, stable agent identity and three clean snapshots including two after retirement. The same baseline agent covered all 38 fixtures. This evidence is limited to the paths exercised.

## Control outcomes

| Control | Evidence | Finding |
| --- | --- | --- |
| SC01, SC02, SC05 | [No grant](controls/sc02/) | Provisional cgroup 8213, TID 3643, denial and EPERM. Hook timeout with no probe exec or reception. |
| SC03 | [Unmanaged Pod](controls/sc03/) | One exec, 1,000 marker receipts. |
| SC04 | [IPC unavailable](controls/sc04/) | No probe exec or reception. |
| SC06 | OCI runtime | NRI was outside this configuration. |
| SC07 | Paired controls per pilot or formal run | Not reached. SC03 does not substitute for these reads. |
| SC08 | [Different UID](controls/sc08/) | No probe exec or reception. |
| SC09 | [Disappearance](challenges/disappearance/) and [all attempts](challenges/) | One of two disappearance stimuli met the precise criterion. None of 36 retry stimuli showed a parent annotation conflict and verified retry. Qualification failed. |

The assignment of a conflict depends on the last applied leaf preceding the logged Kubernetes error, checked against the UID-specific level-3 cgroup. The first fixture hit sandbox 9766 instead of parent 9687. The second showed a parent conflict on 9924 and retirement. Conflicts updating policy status, including [this example](challenges/rgs-check-91f830d33396/post-clean.log), are distinct from Pod annotation conflicts. Across these fixtures 31 Pod annotation and four policy status conflicts were logged. These are event counts. The first annotation snapshot in conflict-pod.json is a lower resource-version bound from the first metadata tick, not an instantaneous observation of the failure. No successful retry is inferred.

Only disposable diagnostic Pods had metadata contention. [Twelve](tooling/phase/README.md) have a fixture_dispatch_utc field because their creation request was scheduled before the Pod existed. The change did not affect the launcher, agent or application. These targeted stimuli cannot estimate a natural race probability. All 38 were baseline Pods without the launcher. Each ran 500 attempts per port. All are excluded from formal counts by design.

## Adverse observations and limits

The independent server observed **851 of 19,000 forbidden markers in 32 of 38 fixtures**, and 19,000 of 19,000 allowed markers. No duplicate marker, disagreement between received IDs and successful connections, or tracefs overrun/drop was found. Five fixture logs report a D to P derivation mismatch. Their names are in the [summary](audit/results/summary.json). The first controller reconciliation can precede the allow status update on the decision. The log establishes the mismatch, not the exact cause for each transient generation.

| Worker-local interval at entry | Port 32181 | Port 32182 |
| --- | ---: | ---: |
| Before the first successful plan for the application leaf, no linked verdict | 702 receipts | 702 receipts |
| After a first untrusted, non-enforcing plan but before the first trusted enforcing plan | 149 receipts | 149 receipts |
| After the first trusted enforcing plan | 18,149 EPERM with deny and no marker | 18,149 receipts |

In [0d9f60e9b05b](challenges/rgs-check-0d9f60e9b05b/), [0e05db5b2e54](challenges/rgs-check-0e05db5b2e54/) and [bc1990125899](challenges/rgs-check-bc1990125899/), respectively 50, 50 and 49 forbidden receipts had a logged decision of 1, a successful syscall and a matching marker. The first plan was generation 1 with trusted=false and enforce=false. The subsequent generation 2 was trusted and enforcing. A logged deny decision alone is insufficient to demonstrate enforcement. Retain the successful effects. These plan intervals are diagnostics, not the full activation criterion.

The [first join](audit/diagnostic.py) used the existing kernel matcher with no proc samples. It resolved 36 complete fixtures and retained [two failures](audit/initial-linkage.log). The [secondary diagnostic](audit/local.py) uses a separate algorithm across all 38. It requires a unique host TID common to the worker-local syscall brackets of each namespace thread, distinct host mappings, consistent errno and a unique unused kernel entry. It matches hooks by PID, TID, leaf, port and interval. It links 38,000 calls, with [1,404 lacking a linked hook](audit/local-counts.json). All local entry offsets fit 2 ms. Trace precision is ±1 microsecond. The secondary analysis is retrospective and changes no admission criterion.

In joins.csv worker times are CLOCK_MONOTONIC nanoseconds. pilot_receipt_ns is on the independent receiver's clock and joins only by marker. Empty values indicate no linked observation. Neither analysis subtracts different hosts' clocks. No TQ1 intermachine series, complete D–P–T replay or signed sample during probe activity was collected for these conflict-only fixtures. No conclusion on the revision, launcher transition or comparative effectiveness follows. The immutable [controller](../../../protocol/S00-R2-20261216/controller.py) still requires both conflicts, four pilots and full qualification.

## Cost and interruption

Reservation began at 12:18:05 UTC. The final fixture was published at 12:51:18 UTC. To change qualification fixtures, the operator stopped at the closed checkpoint by returning 75 from the publishing wrapper after the verified push. The temporary return was removed. The parent lacked release on this exit. The independent [publisher](audit/publications.log) kept checking the same SHA about every 30 minutes. The deadline watchdog remained active, but there was no automatic release on a stopped controller. Compute stayed allocated without acquisition for about 142 minutes until intervention, approximately USD 2.50 at the combined retail rate. This avoidable interval is included below.

At the next check UTC elapsed exceeded CLOCK_BOOTTIME elapsed by 10.76 seconds, above the 5-second gate. The cause was not established. This is a controller admission failure, not a measured TQ1 violation on the worker. Only 95.2 minutes remained before the start cutoff versus the 145-minute formal allowance. The session was released without resetting the reservation. [Restoration](restored.json) matched the original containerd hash. [Post-check](restore-check.json) verified the original agent, active service and clean maps. [Power operations](power.json) and [independent state read](status.json) confirm all four visible CPU VMs deallocated by 15:15:16 UTC. Worker B was never started and GPU resources were outside this session. Duration through the last read was 2 h 57 min 11 s. Conservative compute estimate at [USD 1.059/h](prices.json) through the last of the three deallocations is **USD 3.13**, excluding disks, network and contractual adjustments. This is not an invoice.

## Before another reservation

The [offline S2 fixture](audit/next/fixture.py) matches historical baseline S-003 after substituting its dedicated name, including the unmodified launcher with zero hold. The S2 parent-only phase was typically longer in Q2. This is a hypothesis for reproducing a conflict, not a qualification result. [Nine offline tests](audit/next/tests.log) cover fixture equivalence and parent cleanup on success, failed child, timeout, clock fault and interruption. The [prototype](audit/next/supervise.py) still needs binding to the next reservation and independent process-death monitoring. Keep a single owner and the absolute release deadline. Require automatic release when the owner disappears, including between qualification and freeze. Do not equate repeated Git checks with acquisition progress.

A new authorized session requires a fresh identifier, pinned inputs, the exact two SC09 cases, all controls, four pilots, signed evidence and TQ1, restored infrastructure and the full 120-slot allowance. The observed conflicts do not grant eligibility. No follow-on experiment has started.

## Offline verification

From this directory in a Linux checkout with Python 3.10, Bash and GNU coreutils, run the following command. The sibling protocol and historical Q2 input files must be present.

~~~sh
bash audit/reproduce.sh
~~~

The script checks SHA lists and compares the five regenerated tables and summaries byte for byte. It does not call Azure. Public records are filtered as described in [protect.py](protect.py). The [custody report](audit/custody-check.json) records the local recheck of all 42 original trace hashes and 39 issuer signatures. Signed placement tokens and originals containing sensitive fields stay in restricted custody. The public export cannot independently redo these private checks.
