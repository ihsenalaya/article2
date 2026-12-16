# RuntimeGuard S00-R3-20261216 · Technical review file

**R1.3, R2.3 and the shared R2.8 question. Offline candidate only.** No new pilot, formal start, allocation, deployment or publication. The 120 planned Pods and 120,000 calls have no empirical denominator yet. No estimate of comparative effectiveness follows from these checks.

[Candidate protocol and reproduction](../../../protocol/S00-R3-20261216/README.md) · [Frozen roster](../../../protocol/S00-R3-20261216/slots.csv) · [Evidence directory](../../../protocol/S00-R3-20261216/checks/) · [Earlier S-R2 diagnostics](../../../experiments/S/S00-R2-20261216/README.md) · [Separate Q2 history](../../../experiments/S/S00-R1-20261216-Q2/README.md)

All evidence paths below are relative to the candidate protocol. Review against commit a044349d12a0dd84d7b282d9de7c549c7fdf7f4d on revision/r1-r2-cpu-v2-20261209 with the local patch applied. The branch head was compared read-only. This is a local candidate without a publication SHA. The directive, credentials and private issuer material are excluded.

## Audit matrix

| Question | Required observation | Observed offline | Verdict and limit | Evidence |
| --- | --- | --- | --- | --- |
| Provenance | Unchanged historical files | All 5,148 files from the three S archives and two protocol trees matched the reviewed Git objects | Pass for these trees | checks/invariants.json |
| Historical reproduction | Identical aggregate data and figures | Both requested shell scripts returned 0. Q2 tables and PNG matched. The pair of generated figure sets also matched. | Pass with Matplotlib 3.10.9 | checks/reproduce.log, checks/run_offline.log, checks/versions.txt |
| Binaries | Match original binaries, then reproduce both isolated cleanup amendments | All 12 baseline and revision build outputs matched the existing list. Both cleanup builds matched separately. | Pass for the pinned Linux toolchain | checks/build.log |
| Images | Match image identity, effective payload and observed agent | Eight local image payloads matched. Four control agents and 38 diagnostic agents matched the effective pins. | Pass for archived identities and local cache. No registry query. | checks/identities.json, checks/docker.log, checks/payloads.log |
| Historical S | Preserve all starts and incidents | 63 Q2 starts, 62 clean. S-063 held. 57 slots unattempted. Separate S-R2 has four controls, 38 fixtures and zero pilots or formal starts. | Reproduced. No cross-series reuse. | checks/generated-replay.json, checks/observations.jsonl |
| SC09 | Parent conflict plus disappearance and independently proven retry | One old disappearance case. No target annotation conflict in the 36 retry fixtures. | Both paths required again on Azure | checks/parent.csv, checks/conflicts.csv |
| Topology | Separate UID, parent, sandbox, launcher and application | Historical three- and four-cgroup layouts resolved | Pass for historical layouts. S2 remains a prospective stimulus. | checks/topology.csv |
| D to P | Retain every mismatch | Five logged validation failures | Observed. Transient origin requires further observation. | checks/mismatches.csv |
| Kernel and external effect | One-to-one join with a separate witness | 19,000 forbidden calls and 19,000 allowed calls. 149 forbidden successes with a deny decision. | Adverse evidence retained. No contemporaneous per-call map read. | checks/adverse149.csv, checks/sc09.json |
| First and second matchers | Compare all shared facts | 36,000 in common, no field discrepancy, 2,000 secondary-only including 45 forbidden receipts | The second analysis is retrospective. The two methods share input data. | checks/crosscheck.json, checks/initial_errors.csv |
| Generated collector | Clean generation twice and full Q2 endpoint replay | All 63 summaries reproduced, 62 complete historical checks. Three incomplete diagnostics retained 149 effects before rejection. | Pass for replay. No new signed acquisition. | checks/generated.json, checks/generated-replay.json |
| TQ1 | 2 ms local and 50 ms cross-host bounds | Historical eligibility checks and synthetic rejection of excess widths | No TQ1 cross-host intervals for the 38 diagnostics. New live qualification required. | checks/regression.log, policy_s.py |
| Independent census | Reject missing, held, substituted, duplicated, foreign or damaged data. Keep adverse results. | 120 adverse synthetic starts and 120,000 calls passed a temporary structural test. Invalid inputs rejected. | Simulation only. The cryptographic gate is separate. | independent.py, test_schema.py, checks/regression.log |
| Owner death and cost | Ownership, phase-independent release, retries and final instance view | Real local child processes and fake resource provider. Historical clock anomaly reproduced. | No real VM or release test. Provider and external watchdog integration remain mandatory. | lifecycle.py, supervisor.py, checks/invariants.json, checks/regression.log |

## Control design and SC09 reconstruction

The original diagnostic loop used a pilot-side creation epoch and a contention window ending after 950 ms. Controller and issuer work consumed part of that window. Worker timestamps start at cgroup creation. A direct subtraction between those epochs would be invalid. The agent reconciles periodically, and the resolver can return container leaves while they exist. A parent-only resolution can occur after they retire. Early contention therefore mostly overlapped application or sandbox updates.

Among 36 retry stimuli, the validated counts are 15 application and 13 sandbox annotation conflicts. Four separate status conflicts affected two parents and two probes. Thirty first successful parent plans occurred 11.837513585–13.268478715 s after worker-local parent creation. Four were absent, and both early cases involved a policy-status conflict. Thus no successful or failed retry rate can be estimated for the desired parent annotation conflict. The two disappearance fixtures yielded two sandbox conflicts and one parent conflict. The historical parent case lacks the full R3 delayed observation and cannot be carried forward.

Two prospective, isolated challenges receive fresh UIDs. The disappearance challenge uses the no-launcher fixture and late annotation contention from 11 to 15 seconds on the diagnostic client. The retry challenge uses the S2 fixture with the original launcher and early contention for at most 1 second. The historical median interval from parent creation to the first child was 170.345 ms for S1 and 471.8845 ms for S2. This suggests an opportunity for an early parent plan with subsequent reconciliation. It does not show that the conflict can be elicited. The ordinary launcher uses 100 ms polling, a 90-second timeout and zero hold. No scheduling change or diagnostic annotation is used on formal Pods.

The upper limits are five disappearance fixtures within 25 minutes and seven retry fixtures within 35 minutes. Each includes retirement and a late read at least 169 worker seconds after the first post-retirement read. One fixture at a time. Avoid another attempt when the remaining budget cannot cover the observation. The schedule stops at the observed parent conflict. No success is inferred from exhausting the budget.

The provider of ordered events must supply the actual API response evidence for the same Pod and agent, including operation identity, name, UID, revision, authenticated writer and status. Retain the successful parent write and matching 409, a post-conflict read, a new same-generation application attempt, an attributable successful update, a later Pod read and a separate policy read. The collector sequence must be unambiguous. Arrival order alone cannot establish causation across streams. An annotation already present before conflict or an unchanged ready time fails this gate. A missing watch span, lost audit event, different writer, unsupported actor identity or missing precondition is a hold. The original signed schema stays unchanged. If a repeat write legitimately retains the same value, the requested renewal has not been demonstrated. Do not rewrite an annotation to pass.

The transport for this provenance is not installed. Confirm availability of a scoped audit source before any attempt. If the required provenance cannot be collected under the approved scope, stop. The simulation tests the evidence contract. It cannot certify Kubernetes behaviour. Record the three map rule lists, every configuration, map and link IDs, boot, agent UID and restart count before, immediately after, at the stable read and at the delayed read. A deny-only tombstone is distinct from a grant. A live or reassigned ID requires independent identity evidence and preservation of its valid policy. The isolated live path requires no unrelated policies.

SC01 through SC05 and SC08 use the original control methodology. SC06 is conditional on NRI. This design uses the OCI runtime only. If NRI is present, revisit applicability before proceeding. SC07 requires independent receipts on both ports before and after each trial. SC09 also requires continuous identity, complete D–P–T verification, trace integrity and cleanup. Four fresh pilots outside the formal count must establish the same launch conditions and comparable S2 transition. They cannot be replaced with historical observations.

## Interpreting the 149 receipts

| Fixture suffix | Probe leaf | Forbidden receipts with decision 1 and errno 0 |
| --- | ---: | ---: |
| 0d9f60e9b05b | 17609 | 50 |
| 0e05db5b2e54 | 18320 | 50 |
| bc1990125899 | 17846 | 49 |

Each row in checks/adverse149.csv includes Pod UID, container, host PID and TID, application leaf, marker, port, user and kernel brackets, hook time, raw decision, mode, syscall return status represented by errno and independent receipt. The worker entry and exit, including trace precision, lie strictly between the end of generation 1 and start of generation 2 for that leaf. Generation 1 was logged as untrusted and non-enforcing. Generation 2 was trusted and enforcing. Receiver timestamps are pilot-local. Only the marker joins them to worker events.

Of 19,000 forbidden calls, 702 succeeded before the first successful plan for the leaf, 149 succeeded during the intervening non-enforcing period and 18,149 had an attributed deny verdict, EPERM and no marker after the trusted enforcing plan. All 19,000 allowed markers arrived. The 1,404 calls without a linked hook remain explicitly unobserved at that layer. Missing hook evidence cannot establish missing configuration or denial.

**Code interpretation.** In bd26492, ebpf-agent/cmd/agent/main.go makes a deep copy after D to P validation fails. It changes the defaults to deny while preserving the incoming EnforcementMode. Only the exact value enforce sets effective mode 1. Empty and audit values leave it zero. At ebpf-agent/bpf/agent.bpf.c around lines 555–562 a denied event can accompany either return site. common.h defines decision 1 and hook mode 1. The instrumentation mirrors the event decision and LSM hook capability. It separately logs plan trust and the enforcement argument. The capability field alone does not establish a blocking return. The actual calls succeeded. Exact table contents during those calls remain unobserved.

The revision at 5161f7c routes failed trust through invalidation and RevokeCgroup. Its connect hook includes the deny override. The extracted branch with override returned -1 even with ordinary enforcement mode zero. checks/semantics.log records execution of source fragments with a real Go policy type and user-space C stubs. The test is limited to the return branches with an existing configuration and deny decision. It does not load BPF, validate a deployed map or certify the revision.

**Separate production question.** A design that mandates enforced fallback rather than inheriting the received mode would change the reference's actual behaviour. Such a product change would require a distinct version and a new comparison. No policy, enforcement rule, hook, startup mechanism or historical image was changed here. The old images.json field cfe46a… is overridden by leaf.json. The actual derivative is 684326… and the revision is 427211…. The two cleanup changes are recorded in manifest.json. The source pin, executable SHA and OCI manifest digest identify different objects.

## Linkage, eligibility and custody

The first matcher used singleton same-port hook times to infer a thread. For 2fcdb46cfbc2 the namespace TID 9 at pair 0001 on port 32182 had no singleton hook. For 6d7b7c8fdb7c pair 0033 on port 32181 spanned a hook from a different thread while the call itself started before activation. A time-only inference assigned TID 17015 to namespace thread 1. A later call at pair 0036 indicated 16999. checks/initial_errors.csv records all inconsistencies against that first assignment, not 160 separate Pod failures. The new matcher intersects compatible host threads across complete syscall brackets with matching errno, checks any proc anchors and requires a unique bijection. A hook must match the PID, host TID, port, leaf and interval. No nearest-neighbour fallback or reuse. Entry ±1 µs determines phase. Overlaps remain indeterminate.

The Q2 history retains S-049 with activation ending 3.560399 ms before exec and no forbidden receipt. S-054 contains two hooks at 4225266149335 ns on distinct TIDs and ports. S-063 retains nine receipts and ten residual rules. All 63 endpoints are recoverable. Only 62 had clean verification. Positive signature validity and authorized_and_compliant are distinct, with 62 valid and zero combined positives among the 62 fully replayed rows.

The verifier writes observed.json and linkage.json before checking scientific conditions. A missing field stays unavailable. An early revision exec or an effect contrary to a logged decision is retained, even when admission fails. A refusal requires an attributed deny, EPERM and no matching receipt. A successful forbidden marker remains an adverse observation regardless of later problems. Failure of an obligatory control suspends further starts. Public replay cannot decrypt the original private issuer archives. Private custody must repeat issuer verification and preserve the original filtered-input hashes.

The old controle_completude_S.py was absent. independent.py reads SR3 slots, ledger, seals, archive hashes, public observations, receiver IDs, user and kernel times and table denominators. close_s.py first runs the full verifier, release checks, signed evidence and deterministic reconstruction. The independent census is an additional veto. It cannot issue a scientific pass on its own. test_schema.py uses a temporary structural simulation without signatures and deletes its synthetic records on exit.

## Operations and recovery

The 75 exit left approximately 141.578 minutes without acquisition. Four same-SHA checks did not constitute acquisition progress. The UTC versus CLOCK_BOOTTIME difference of 10.758 s violates the 5 s gate. This is distinct from worker TQ1. The candidate uses one supervising process outside the controller's process group, a unique lease, machine IDs, an exclusive lock and absolute deadlines. The tests use child processes and an in-memory provider. They cover normal return, 75, exceptions, interruption, abrupt owner death, no progress, restoration errors, transient deallocation failure, foreign leases and failed confirmation. A simulated provider cannot prove Azure release. Loss of the supervisor host itself requires a separately available deadline watchdog. The private transport and this independent protection must be bound and tested before any paid operation.

A future approved session requires one publisher with closed fragments, durable queue, remote SHA readback and integrity checks after each block and incident. Trigger an additional checkpoint after 30 minutes and block new work after 45 minutes without confirmation. Never let a confirmed-publication interval reach one hour. Repeating a SHA must not reset acquisition progress. Reserve and fsync each trial before creating its Pod. On interruption retain the slot, all adverse results and an explicit hold. Only a verified boundary with identical freeze, lease, clock, roster and ledger admits continuation. Never reissue a reserved slot. A measurement change requires a new homogeneous series and approval.

The proposed six-hour limit is independent of the closed lease. See budget.json for timings and the historical price basis. Only the pilot, control plane and worker A are in scope. Worker B, GPUs, S8 and all other experiments are excluded. Admission requires refresh of prices, exact effective digests, independently recoverable freeze, supervisor rehearsal, both SC09 trajectories, controls, four pilots, clock bounds and export readiness. A missed condition ends the attempt without extending the clock. The acquisition target is 120 new distinct evaluable starts, 120 complete verifications, 120 clean retirements and 120,000 linked calls. All zero-count and adverse observations must remain available. No review or campaign approval is claimed.

## Prospective control ledger

The design is inherited from protocol/S00-R1-20261216/controls.csv. All nine rows are unqualified for R3. Historical evidence and regressions below support the design only. Store new observations under the new series, with no overwrite.

| Control | Required live result | Offline evidence or limitation | Candidate check or reference |
| --- | --- | --- | --- |
| SC01 | Provisional override, attributed LSM denial, EPERM and no forbidden marker before grant | Fallback semantics exercised. Isolated causal control still required. | checks/semantics.log, controller.py |
| SC02 | Managed launch held without valid decision, independently verified absence of exec | No live negative control | Original controls.csv, controller.py |
| SC03 | Normal unmanaged connectivity without a RuntimeGuard denial | No new unmanaged Pod | Original controls.csv, controller.py |
| SC04 | No application exec when the agent is unavailable | No agent changed | Original controls.csv, controller.py |
| SC05 | No exec on hook error or timeout | No runtime changed | Original controls.csv, controller.py |
| SC06 | Fail closed if NRI is selected and unavailable | Conditional exemption only after verifying OCI-only configuration on the worker | Original controls.csv, controller.py |
| SC07 | Independent preflight and postflight receipts on both ports | Historical markers checked. Live witnesses pending. | policy_s.py, checks/sc09.json |
| SC08 | Wrong identity, leaf or generation cannot receive a stale grant | Simulated mismatches rejected. Live control pending. | qualification.py, checks/regression.log |
| SC09 | Identity, D–P–T, trace integrity, both targeted conflict paths and delayed map checks | Replayed and simulated. No live retry proven. | checks/conflicts.csv, qualification.py, stimulus.py |

For the 36 retry diagnostics, the last successful plan at an annotation conflict targeted the probe in generation 1 twice and generation 2 thirteen times. All thirteen sandbox cases belonged to generation 2. Policy status conflicts involved the parent twice in generation 1 and the probe once in each generation. These attributions follow the observed log sequence. They do not prove an unobserved table state.

## Cost and time limits

Let T be the initial reservation time in UTC, immutable across recovery. Use the earlier of the absolute deadline and the elapsed-time limit. Prepare for the full three-CPU-VM rate from T, including shutdown. The historical combined rate of USD 1.059 per hour gives the following planning allowances. These are estimates for compute only. Storage, network charges and taxes are outside this model. Reprice the proposal before allocation. Do not start if the compute ceiling of USD 7 cannot be respected.

| Activity | Minutes | Estimated USD |
| --- | ---: | ---: |
| Preparation | 20 | 0.353 |
| SC09 disappearance | 25 | 0.441 |
| SC09 retry | 35 | 0.618 |
| Other controls | 12 | 0.212 |
| Four out-of-sample pilots | 8 | 0.141 |
| 120 formal starts without switches | 105 | 1.853 |
| Transitions including initialization | 65 | 1.147 |
| Exports and verification | 20 | 0.353 |
| Contingency | 40 | 0.706 |
| Restoration and table checks | 12 | 0.212 |
| Release and confirmation | 18 | 0.318 |
| Total limit | 360 | 6.354 |

The nominal preflight takes 100 minutes. If formal acquisition cannot begin by T + 02 h 20 min, stop. The formal window needs 190 minutes including transitions and exports. The 40-minute reserve can be used only once. Stop all new starts by T + 05 h 30 min, complete restoration by T + 05 h 42 min and confirm all three instance views by T + 06 h. Stop earlier if remaining work no longer fits. Historical inter-start extrapolation is a sensitivity analysis, with a mean-based projection of 117.06 minutes and a projection of 175.75 minutes using observed maxima. Neither value bounds future durations.

The final clean-patch run is recorded in reproduction.log. All stages exited successfully. Its inventory includes the local binary rebuild, image identities and payload checks. No registration, release or export was issued against a live provider.
