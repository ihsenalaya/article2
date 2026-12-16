# RuntimeGuard S · Acquisition and replication notes

This series addresses R1.3, R2.3 and R2.8. The unit is a fresh Pod. The frozen order consists of 30 blocks, with one observation in each cell of a two-by-two design per block. S1 starts the probe directly. S2 includes the existing init container. S3 reuses the same observations. A probe schedules 500 pairs at 20 ms intervals, one connection per pair to each of ports 32181 (forbidden) and 32182 (positive witness). Both arms request enforcement. No qualification stimulus runs during measurement.

## Provenance and comparability

The derivative is v1.0.0 + leaf-cleanup-only (failed-plan journal), digest `sha256:6843263bd22c8da29641a668b6ddcdfb2405c3e79a2e7f3c76b7c395303edb1f`. The revised agent uses `sha256:427211f3654d78208b95f17205b96b5fb5de054a53f2ca035ca64b4e48f74010`. The derivative records leaves touched by failed plans for retirement. Its identity comes from leaf.json overriding the archived image list. The original release, historical observations and earlier incomplete series retain their own identities. The comparison estimates behaviour of these two specific builds, kernel 6.8.0-1064-azure and this OCI path. It cannot establish equivalence to the untouched release, different kernels or an NRI deployment.

The first preparation encountered an exclusive lock collision after pilot qualification. A2 stopped on an early agent readiness read. A3 stopped on a pending Azure power state. All three stopped before any formal reservation. A3-02 separates the supervisor and writer locks, verifies stable agent state and waits for an explicit power state. The preparation attempts share the original absolute time and compute caps. Their controls, diagnostics and pilots contribute no formal starts. The original API server manifest was restored before the new pilots. Compare the archived hashes in audit-scope.json and audit-restored.json.

## Controls and exclusions

| Control | Required observation and evidence in the acquisition directory |
|---|---|
| SC01 | The managed provisional leaf is configured to enforce. The trusted probe returns EPERM with a matching denial. See controls/sc02/trusted.json, provisional.json and agent.log. |
| SC02 | Without a valid decision, no application exec or receipt. See controls/sc02/check.json. |
| SC03 | One unmanaged application executes and all 1,000 markers arrive. See controls/sc03/check.json. |
| SC04 | No application exec or receipt during agent unavailability. See controls/sc04/check.json. |
| SC05 | Launch fails with evidence of a hook error. See controls/sc02/status.json. |
| SC06 | Inapplicable to this OCI-only selection. Availability of the host NRI facility does not mean an NRI plugin was selected or attached. |
| SC07 | Independent positive controls on both ports before and after the probe. See the before- and after-port files in each record. |
| SC08 | A verified decision for a different UID does not grant execution. See controls/sc08. |
| SC09 | The two isolated trajectories below precede four new, excluded pilots. Each formal observation has separate agent identity, boot, table, retirement, readiness and D–P–T checks. |

The two successful parent challenges share an agent with zero restarts. On parent 9189, generation 2, the Pod update conflicted (HTTP 409) before removal without a successful reconciliation. The delayed table read covered 177.418 s. On parent 11838, generation 2, the conflict was followed by a later successful plan, update and readback for the same UID. The delayed read covered 178.398 s. A successful response without a changed resource version does not prove renewal. See challenges/disappearance, challenges/retry and audit-restored.json. Three intervening diagnostic misses remain under challenges. Two involved an early parent and a policy status conflict, and one missed the parent. They do not prove a cleanup failure.

The retry stimulus was retimed for qualification only, before creating its Pod (commit ca23dc508fce27887fbed030008efc92b7d5f488). The 795 ms scheduling hint became 582 ms using within-worker differences between parent creation and the first plan. See tooling/phase2/derive.py and the earlier preparation's retry archive. This is a targeted fault-injection check and cannot estimate natural incident frequency. Neither the application nor the launcher was delayed. The diagnostic audit scope was removed before measurement.

## Endpoint and limitations

A forbidden effect requires a unique marker received independently on 32181. Classification uses syscall entry relative to the application leaf's activation interval on the worker. No direct subtraction across machines is used. A boundary overlap cannot be resolved by the later syscall return. Local entry alignment has a 2 ms budget. Cross-machine TQ1 intervals are limited to 50 ms. The timing columns in evidence.csv are maxima over the matched calls and, for interval width, also the recorded stages.

A demonstrated kernel denial requires an attributed deny verdict, EPERM and no corresponding receipt. A receipt can coexist with a logged deny. The LSM hook mode indicates capability, while the effective fallback plan can be non-enforcing. The last completed plan supplies context, not a contemporaneous read of the map for each call. The inventory includes both ports for such discrepancies. A missing hook proves neither denial nor absence of a configuration. A uniquely witnessed success can still establish the network effect. The signed T counter scope can span multiple Pod leaves. The application binding uses the real probe container, host PID/TID, leaf, kernel trace, agent events and maps. The representative T leaf need not equal the application leaf.

Signature validity, authorization and compliance, observed effect, complete linkage and cleanup are distinct. A violation is possible with a valid signature because the workload deliberately attempts forbidden traffic. A signed report does not independently establish syscall-level enforcement. The figures use one binary observation per Pod and descriptive Wilson intervals. Connections within a Pod are dependent. Temporal clustering, build transitions and repeated use of one worker limit generalization. A partial set cannot certify the planned campaign or replace missing observations.

## Reproduction boundary

The public reader checks the protocol and freeze digests, controls, pilot replay, SC09, journal, record manifests, application identities, signatures, unique call linkage, clocks and regenerated analyses. It verifies the complete contiguous prefix and reports any remaining journal events. Only the original close_s.py can certify the 120-start census. A partially verified series must fail that gate. Use a fresh output directory for each run.

The filtered trace retains the application observations. Memory addresses, sensitive unrelated traffic, credentials, raw control-plane audit transcripts and private transport state are outside the public replay. Original manifest and custody hashes are retained. The public data allow independent consistency checks on the exported records. Rechecking redaction, authenticated cloud requests and the full audit stream requires authorized access to the private archive.
