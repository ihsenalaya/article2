# R2.14 — P1 owner conditions before inference

All seven outcomes matched the protocol. Case 1 used a real CPU access
decision. The six hardware cases ran in [P9](P9-session.json) on one H100.
[Case 6](06/review.json) answers the main question. OPA accepted the request
and the VM evidence was valid. With no GPU proof in the submitted dossier,
the RuntimeGuard agent withheld the OCI release before vLLM could start.
This extension is independent of the closed N10 network trial set.

| Case | Expected | Observed | Bench |
|---|---|---|---|
| 1 | Unentitled reader refused | RequestNotAuthorized • R214-P1-01-18297da80397 | CPU, real OPA |
| 2 | Control grant | [Approved](02/review.json) | H100 |
| 3 | Enriched grant | [Approved](03/review.json) | H100 |
| 4 | VMReferenceMismatch | [VMReferenceMismatch](04/review.json) | H100 |
| 5 | GPUReferenceMismatch | [GPUReferenceMismatch](05/review.json) | H100 |
| 6 | GPUProofMissing | [GPUProofMissing](06/review.json) | H100 |
| 7 | VMProofMissing | [VMProofMissing](07/review.json) | H100 |

The [parent protocol](../../../protocol/E10-owner-P1/PROTOCOL.md) and [input commitments](freeze.json)
precede the reader request. The [signed receipt](01/receipt.json) covers the
controller's explicit denial and terminal path. No downstream client was
instantiated. Only the authenticated lab reader was tested in the formal
CPU unit. The public replay verifies both detached Ed25519 signatures,
profile separation, recorded decision, request digests and experiment order.
The published public keys are laboratory pins, not an external certification.
The CPU test does not observe an OCI denial.

[Development data](cpu-rehearsal.json) use a separate simulated identity,
hardware and map backend with real OPA, OpenBao Transit and the operator
and agent verification code. The observer follows a disposable Linux child.
The [historical replay](historical-replay.json) uses N10 evidence at receipt
time. These are engineering checks only. The proof bytes, signing material,
corpus, signed hardware tokens and bearer credentials stay private.

From the repository root on Linux, using Python 3.12 with cryptography,
Go 1.25.14, OPA 1.23.3 and OpenBao 2.7.3, set OPA and BAO to their
absolute executable paths. Use the same OPA binary digest to rerun case 1.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol/E10-owner-P1"
r="$c/experiments/HCPU/E10-owner-P1"
python3 -B "$r/verify.py" --opa "$OPA"
OPA="$OPA" BAO="$BAO" bash "$p/run_cpu.sh" "$(mktemp -d)"
```

Omit --opa for public signature and structural verification alone.
The first command validates archived observations without acquiring any new
formal unit. Development replays generate new random keys, identifiers and
timestamps. Compare the outcomes, not byte identity of regenerated events.
With restricted originals, run python3 -B "$p/attestation_replay.py" "$N10"
against the immutable N10 state directory for the component-level replay.

## First hardware reservation

[P1 incident](P1-incident.json) occurred at the pre-deployment pin check.
The H100 reached running state and SSH was available. The safety check
stopped before the rollout transaction, before the two diagnostic Pods and
before any of the six application requests. The preflight error can denote
a symbolic link or a different existing public key. No live fingerprint was
recorded. The archived boot configuration specifies a systemd-tmpfiles copy
of the H0-A3 public key into volatile storage. This differs from the last
N10 public anchor expected by the deployment check. This explains a possible
state divergence, but the live file contents cannot be inferred retrospectively.
No trust override was attempted. The cleanup command exited successfully and
reported no rollout transaction. A full controller restoration was not attested.
The independent observer and instance view both confirmed deallocation.
The measured reservation lasted 249.59 s, estimated compute USD 0.4839.
No formal case or OPA evaluation on the H100 is attributed to this incident.

## Recovery preflight after P1

The [P2 offline record](P2-preflight.json) covers a separate technical
deployment. The protocol, owner data, agent and operator images and six
unissued case identifiers remain fixed. These checks contribute zero
observations to the hardware experiment. The campaign uses the N10
deployment as its technical baseline and P1 as the last lease.
Deallocation of the last lease and the absence of earlier case reservations
are checked separately from the deployment state.

The controller collects a bounded diagnostic inventory before the trust
check. A diagnostic digest has no role in granting access. An unchanged N10
anchor must match the pinned public file exactly. The alternative boot
state requires an exact match to the archived H0-A3 key, its distinct
persistent source and a unique system tmpfiles rule with the archived digest.
Unknown keys, unsafe paths and ambiguous sources stop activation. With
rollback armed, the controller rechecks the idle state, object identities,
configuration and absence of outstanding grants. It restores the volatile
N10 public anchor atomically and verifies it by reading the file again.
The A3 bootstrap key never authorizes inference. These are intended
transitions. No observation on a new boot is implied.

| Local evidence | Result | Scope |
|---|---:|---|
| [Filesystem and rollout tests](P2-bootstrap.log) | 36 passed | Isolated files, mocked controller and runtime |
| [Supervision checks](P2-simulation.json) | 74 passed | Simulated lease, clock, termination and release outcomes |
| [Controller replay](P2-integration.log) | 6 paths, 12 faults rejected | Archived development inputs and simulated service responses |

The public verifier checks the file commitments and replays the reader
decision. To exercise the filesystem checks from a Linux checkout, run

```sh
c=campaigns/r1-r2-cpu-v2-20261209
(cd "$c/protocol/E10-owner-P1" && python3 -B -m unittest -v boot_pin_test rollout_test)
```

The controller replay needs the restricted N10 controller directory and
the CPU rehearsal output. Use the same Python environment as for the CPU
rehearsal and run

```sh
python3 -B "$c/protocol/E10-owner-P1/attempt_test.py" --controller "$N10_CONTROLLER" --snapshots "$CPU_OUT/replay"
```

The supervision simulator and private transport depend on the restricted
bench inventory. Only the test outcomes and commitments are public. The
public P2 driver redacts the same two fields as P1. The offline checks do
not establish which public key was loaded on the P1 boot, successful
installation, hardware conformity, a refusal by the live agent or a key
delivery. The connection between GPU allocation and the application also
depends on authenticated host observations. No case tests interruption
of an active CUDA kernel.

## Deployment build selected after clean replay

[P2-build.json](P2-build.json) records the candidate used in P3. The earlier
[hardware inventory](hardware-preparation.json) remains part of the P1
incident record. Its agent, gpu-decision and owner-policy binaries are
superseded. The pre-staged agent did not reproduce from the published
source. Its Go symbol table lacked the separate OwnerRequirements.Validate
method present in the rebuilt agent. The local operator package had been
updated after that binary was built. The two decision tools had also been
built earlier with different CGO and path settings. No effect on hardware
can be inferred from a binary difference alone. The failed P1 deployment
never reached an application request.

The replacement agent and tools use the same published checkout. The
manager, observer and external verifier retained their original deployment
hashes. The stripped verifier and explicit observer file order account for
differences from the development binaries produced by run_cpu.sh. The new
OCI image uses the same restricted N10 seed. The build changes no case,
criterion, owner reference, model or inference image. The six CPU adapter
paths used actual OPA and Transit with the rebuilt decision tools and
independent agent checker. Placement, measurements and Kubernetes responses
were simulated. The hardware results are reported below under P9.

Reproduce the seven Linux executables with Go 1.25.14 on amd64. Set N10_OUT
to the absolute directory containing the restricted agent and controller
seed archives for the additional OCI checks. Leave it unset for public replay.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
out=$(mktemp -d)/build
bash "$c/protocol/E10-owner-P1/build_p2.sh" "$out"
python3 -B "$c/experiments/HCPU/E10-owner-P1/verify.py" --build "$out" --opa "$OPA"
```

The previous deployment and the original formal reader receipt remain
immutable. No P2 allocation is evidenced by an offline build record.

## P2 startup incident and P3 admission checks

The [P2 lease](P2-incident.json) ended after 66.76 seconds (estimated USD
0.1294). Two instance-view reads caused assertions in the transport. The
independent observer recorded an unconfirmed power state during startup.
The controller had already begun closing when a later read returned
`PowerState/starting`. The two original failing payloads were not retained.
An empty status list is consistent with the record, but its exact contents
cannot be established. There was no SSH session, rollout or case reservation.
The independent observer and instance view both confirmed deallocation.

The [P3 preflight](P3-preflight.json) preserves the six original application
slots and P2 build. The gateway now treats only the absence of a power code
as a transient observation during an already-issued start. It checks the
owner and deadline before each GET and checks resource identity, SKU and
security settings anew. It issues at most eight reads per transport request.
No new start command is issued. An unknown or ambiguous status never
establishes readiness. The direct Windows simulation supplied two empty
lists followed by a starting state. It also checked a duplicate status,
a resource mismatch and a confidentiality mismatch. The independent shutdown
mechanism and the stop reserve are unchanged. The owner and transport use
the same numerical time and cost limits.

The [nine local tests](P3-start-tests.log) can be replayed independently.

```sh
(cd campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1 && python3 -B -m unittest -v boot_view_test)
```

The public launch driver uses the same two redactions as P1. The private
gateway, subscription, raw instance views and the original signed evidence
remain restricted. The diagnostic bootstrap and startup observations do
not count as any of the six hardware attempts.

## P3 result and correction of the target build

The [P3 incident](P3-incident.json) preceded all application requests.
The independent instance view confirmed deallocation. Elapsed reservation
time was 261.06 seconds, estimated at USD 0.5062. P1 through P3 consumed
approximately USD 1.12 in total at the stated rate. These are elapsed-time
estimates rather than invoice items.

On this boot the controller matched the volatile public key, the persisted
H0-A3 key and the system tmpfiles rule to the archived digests. It restored
and read back the N10 anchor before the diagnostic rollout. This observation
establishes how the P3 boot was initialized. The P1 boot has no equivalent
record.

During rollout the observed agent PID disappeared before its cgroup could
be read. The transcript places the subsequent restoration request at the
timer stop, after verification of the base controllers and creation of a
guest receipt. That second stop returned status 5. The host receipt was
not exported in P3. A recovery deployment must read it, verify baseline
resources and executables, and check for idle state before changing the
controllers. The recovery gate distinguishes the pre-existing controllers
across a proven boot change from new study controllers. No restart is
accepted for a new study controller. A repeated timer stop can succeed
only with a verified restoration and an inactive or absent timer.

### Target-specific error

The P2 build reproduced exactly, but the selected embedded object was the
generic CPU version. The agent packaged for P3 contained the 61,072-byte
object `b716a0ba…`. It read the chained LSM return at offset 24 instead of
32 and lacked the H0 signed directory helper. The archived [A3
replay](../../../protocol/H100-activation-20261218-A3/replay.py) documents
the rejected hook prototype on this target. The missing process is consistent
with an agent initialization failure. P3 did not capture the terminating
agent's log, so this explanation remains unconfirmed. No observation here
is an owner-policy rejection, a vLLM execution or a key-service decision.

The [corrected P4 build](P4-build.json) uses the historical
[A3 ABI adjustment](../../../protocol/H100-activation-20261218-A3/build_bpf.sh)
and the [A5 signed directory helper](../../../protocol/H100-launch-20261218-A5/trees.h).
It reproduces the 66,096-byte object `92563eea…` inside the N10 seed. An
independent readback of the new OCI archive verifies that this exact object
is present once in the agent binary. The other six
executables are unchanged. The owner plan, inference image and six application
cases are unchanged. [P4 preflight](P4-preflight.json) records the static
preparations. [Local tests](P4-offline.log) and [simulated lease
checks](P4-simulation.json) add zero experimental observations. These checks preceded the hardware reservation.

### Reproduction of the target correction

The public tests require no cloud access. The supervisor fixtures that use
the private installation are represented by their results and commitments.
The controller captures service status and logs before rollback and limits
the exported diagnostic to selected fields. Its raw files stay private.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol/E10-owner-P1"
r="$c/experiments/HCPU/E10-owner-P1"
python3 -B "$r/verify.py" --opa "$OPA"
(cd "$p" && python3 -B -m unittest -q target_p4_test rollout_p4_test rollout_test boot_pin_test boot_view_test summary_p2_test)
```

For the restricted rebuild use the archived H100 kernel header, LLVM 14
and the matching libbpf headers, the pinned Go toolchain and the N10 OCI
seeds. Use a fresh output directory outside the repository. Set HEADERS to
the directory containing vmlinux.h, LIBBPF to the include root and N10_OUT
to the absolute directory containing the N10 seed archives. The development
checkout retains its original generic object.

```sh
export HEADERS LIBBPF N10_OUT
out=$(mktemp -d)/target
python3 -B "$p/build_p4.py" "$out"
python3 -B "$p/target_p4.py" --candidate "$out" --seed "$N10_OUT/agent/guest/images/agent-h0trees5.oci.tar"
```

## P4 acquisition incident

The acquisition code was frozen at [0faf20a](https://github.com/ihsenalaya/article2/commit/0faf20ad0b5bc5410a812a4b94191e583ef09a15).
The [index](results.json) separates expectations, observations and gaps. Two
device opening checks precede the owner cases and contribute no formal units.
A case is counted only after replay of its private evidence. The public
checker validates the projected commitments and counts. Readers with the
originals can call replay_unit.replay in the pinned controller environment,
then corroborate.corroborate with the archive root and the returned review.
The latter cross-checks the reservation, session, evidence and output digests.
Run python3 -B "$r/publication_test.py" to check synthetic publication
checkpoints and rejection of inconsistent timing, cleanup and aggregates.

Registration and closure times are controller UTC nanoseconds. Boundary
times are UTC seconds from the first and final authenticated exchanges
for a grant, or the signed agent decision and the host acknowledgement of
the signed stop request for a refusal. The acknowledgement has no separate
device signature. Kernel execution and exit use node monotonic nanoseconds.
No duration combines these clocks. An aborted acquisition is inconclusive.

The business request is evaluated by live OPA. The signed decision fixes
the profile in P.spec.ownerRequirements. The older evidenceHash and
gpuAssignmentHash retain their common placement digest. The owner check
uses the verifier signature and session context. P.status.attestation
exposes the observations and reason, with no independent authority. The
GPU-to-process link also relies on the privileged host. The intervention
concerns first execution only. The same-host reference changes cannot
establish migration or interruption of an ongoing CUDA computation.

[Reservation P4](P4-incident.json) completed both preliminary access checks
and reserved case 2 once. OPA accepted the real request. A packaging step
then exposed a controller profile containing 197 file paths instead of 201.
During assembly, copying the guest assets over the controller replaced
the D10 controller module with an earlier guest copy. The prior adapter
test imported the original D10 module directly. The four missing entries
and both module hashes are in the [attempt record](02/incident.json).
The other requested rights agree. The controller rejected this difference
before calling Transit. No D, derived P or owner attestation decision exists
for this attempt. Six observer records, zero drops and zero successful
executions establish the absence of launch in the recorded interval.
The final OCI assertion also failed because the positive transition never
occurred. This is a technical incident, ineligible for either endpoint.
Both table readbacks were empty. Restoration and the closing inspection
succeeded. The independent shutdown controller and the instance view both
reported deallocation. Any technical repeat must reference this attempt
and receive a new identifier.

## P5 acquisition

The [frozen package](P5-preflight.json) preserves the two distinct D10
modules. Only initially identical files on an explicit list may be rewritten
together. All other unclassified differences stop packaging. The controller
checks its profile against the immutable workload before a lease and repeats
this check after reading the host cache and after switching the runtime.
The H100 binaries, references, owner comparisons and expectations are
unchanged. The next case 2 must have a fresh attempt ID linked to the P4
incident. Cases 3 through 7 had no previous reservation.

The [local replay](P5-adapter.json) exercised both final archives with
live local OPA and disposable OpenBao Transit. All six historical paths
reproduced the pre-signing error. The corrected archive produced six
signed decisions, two simulated grants and four simulated refusals.
Kubernetes observations and hardware were simulated. See the [unit
tests](P5-unit.log) and [supervisor simulations](P5-simulation.json).
The latter include intentional retirement during shutdown and owner loss.

From the protocol directory, run the public tests with
`python3 -B -m unittest -q package_p5_test rollout_p5_test`.
For restricted replay, set CONTROLLER to the unpacked controller root,
GUIDE to the original P4 host inventory and TOOLS to the pinned tools directory.
Use `python3 -B adapter_bundle_test.py --controller "$CONTROLLER" --guide "$GUIDE" --tools "$TOOLS"`.
Add `--expect-p4-rejection` only with the original P4 controller.

### P5 observed outcomes

The acquisition code is pinned at [b5ab0ac](https://github.com/ihsenalaya/article2/commit/b5ab0acdf92b61102dcd4921d7a8540a7de559c5).
A [local prerequisite check](P5-local-preflight.json) stopped before an Azure
lease or workload reservation. The device helper and OpenBao binary were
staged with the P4 digests. The same 251-file controller commitment was
reverified and the verifier configuration path checked before admission.

[Reservation P5](P5-incident.json) ended before an SSH connection or Pod
reservation. The independent watcher could not confirm two power reads
during boot. Its old error grouped missing and invalid codes. The retained
log cannot distinguish these causes. Subsequent reads established starting,
then deallocation. There were no decisions, owner comparisons or workload
observations. The P4 incident remains the only issued hardware attempt
through this checkpoint.

## P6 acquisition

The [new package](P6-preflight.json) preserves the P4 incident and the P5
shutdown. P5 never reached SSH, so P4 remains the most recent guest closure
to be checked. The identity of each prior instance, the boot sequence and
the application attempt ledger are distinct checks. A second boot must be
supported by guest evidence. No boot is inferred from a start request.

The [power parser and retry logic](../../../protocol/E10-owner-P1/boot_p6.py)
were extracted from the private observers. After a start intent, a missing
power code can trigger a read-only retry up to 60 seconds from that same
intent. Each observer checks the target before accepting a power state.
A changed identity, multiple power codes or a malformed code fail the check.
The historical error did not distinguish absence from invalidity. The test
with a missing power code twice exercises a possible sequence only.
Neither absence nor a stopped VM is accepted as deallocation.

The [CPU replay](P6-adapter.json) uses the final candidate and archived P4
programs. [Unit tests](P6-unit.log) and [supervision simulations](P6-simulation.json)
are excluded from the formal table. To replay the public tests from the
protocol directory use
`python3 -B -m unittest -q boot_p6_test rollout_p6_test rollout_p5_test package_p5_test target_p4_test rollout_p4_test rollout_test boot_pin_test boot_view_test summary_p2_test`.
The historical OPA check and private package replay commands above apply.

### P6 incident after signing

The [P6 controller](P6-session.json) restored the bench and confirmed
deallocation. The [case 2 repeat](02/incident-p6.json) produced a real OPA
allow and a Transit signature. The independent verifier replayed the token
at decision epoch plus one second. The acquired P.spec is byte-equivalent
under canonical serialization to the independent derivation. Both archived
API snapshots have the same policy UID and generation 2. The controller
expected generation 1 and stopped before the component challenge. Neither
a missing proof nor an owner refusal can be inferred. The recorded launch
observer saw zero successful executions and zero lost records. The closing
OCI assertion therefore could not confirm the intended positive transition.

The operator can create an initial provisional policy while awaiting D
status and update its spec after placement is allowed. Which update came
first is not established by these snapshots. Generation 2 is compatible
with this lifecycle. The signed decision version and the Kubernetes policy
generation belong to different objects. A replay of this incident uses two
archived reads, including the late snapshot. It cannot retroactively qualify
a launch or measure attestation or inference.

## P7 technical repeat

The [preflight record](P7-preflight.json) links the next case 2 request to
P6. The controller now checks the independently derived spec, records the
actual Kubernetes UID and generation, and checks both on subsequent reads.
The version of the signed decision stays independent. The owner data,
model and GPU profile remain fixed. The previous P4 and P6 attempts are
retained as technical incidents.

The [CPU replay](P7-adapter.json) exercised cases 2–7 at policy generations
1, 2 and 7 with decision version 1. All 18 paths used OPA and OpenBao.
The API and hardware observations were simulated. The [139 unit tests](P7-unit.log)
and [300 supervision checks](P7-simulation.json) cover preparation only.
They contribute zero H100 results. The release deadline was rescheduled
before any P7 start request. The session remains limited to 4,500 seconds
including 900 seconds for shutdown.

Run the additional tests from the protocol directory with
`python3 -B -m unittest -q rollout_p7_test`. The P7 bundle test requires
the restricted controller, guest guide, and offline tools. Run it once per
generation with `adapter_bundle_p7_test.py --controller DIR --guide FILE
--tools DIR --generation N`. Full independent replay of private observations
requires the archived originals and preselected trust anchors.

### P7 closure

The [P7 session record](P7-session.json) documents an activation incident.
The guest completed preparation, then a command in the controller diagnostic
stage returned 255. The outer activation script exited with status 75.
The snapshot showed both controllers ready with zero restarts. It does
not identify the failing command. No diagnostic Pod or application case
was issued. Case 2 therefore keeps the P6 incident as its latest attempt.

The restoration command returned zero and the two image and executable
identities matched the previous baseline. The separate closing comparison
was never reached, so the supervisor did not certify full closure. Both the
Azure instance view and the independent observer confirmed deallocation.
The measured interval was 259.69 seconds, or USD 0.5035 at USD 6.98/hour.
Total estimated compute through P7 was USD 4.5180.

## Preparing subsequent sessions

The [updated controller](../../../protocol/E10-owner-P1/r214_preflight.py)
runs the read-only payload scan alongside identification and device
diagnostics. Only successful completion of both paths permits the switch
to the application profile. The guest still checks the current runtime
image reference, file inventory, GPU status, secure boot and TPM device.
Fresh per-request evidence and the independent shutdown observer remain
mandatory.

The [recorded verification intervals](preflight-performance.json) were
235 seconds in P4 and 227 seconds in P6. Of the latter, approximately
97 seconds were spent on the image and 130 seconds on the model and
host checks. The two device probes took an additional 76 seconds. P7 failed earlier, so it provides no measurement of this
optimization. The first run reads the full image and model. The controller
can reuse a large file on later runs only if the expected digest, size,
VM and verifier scope, manifest and kernel fs-verity measurement agree.
If fs-verity is unavailable, the file is hashed again. No filesystem
feature is enabled by the controller. The controller records scan duration, wait time, cache hits and bytes
reused. Device-only probes may overlap with file reads. No model launch
may overlap with verification.

Use [r214_stage.configure](../../../protocol/E10-owner-P1/r214_stage.py)
on the fresh controller directory before creating the asset archive.
Pass the generated series, manager and rollout source texts. Package the
returned entry points and the installed modules together, then freeze
their hashes. The stage rejects an already sealed directory. A failed
command reports its code location without exposing command arguments.
Run `python3 -B -m unittest -q r214_preflight_test` in the protocol directory
for the [offline tests](../../../protocol/E10-owner-P1/r214_preflight_test.py).
These tests simulate immutable measurements and use disposable files.
They provide no GPU timing or additional hardware result.

## P8 preparation

The [package record](P8-preflight.json) distinguishes the most recent
deployment (P7) from the most recent case 2 attempt (P6). The new boot
must match the archived restoration receipt and the current baseline
before activation. The only diagnostic information requested from the
previous traceback is the list of rollout source line numbers.
The application adapter, owner inputs, model and OCI image are unchanged.

[Local simulations](P8-simulation.json) cover the updated release checks.
The [series driver](../../../protocol/E10-owner-P1/series_p8.py) already
includes the concurrent preflight. The guest rollout is packaged with
`r214_stage.diagnostics` to report the failing source location. The public
verifier checks that transformation. No hardware observation follows from
package construction.

## P8 acquisition

The [case 2 attempt](02/incident-p8.json) follows the P6 incident with a
fresh request. The [session](P8-session.json) records one reserved slot
and zero completed hardware cases. Cases 3 through 7 did not run.

OPA allowed the request. Private replay checked the signed request,
re-evaluated OPA, verified the Transit signature on D and reconstructed
the policy. Two API reads agreed on the policy UID, spec and generation 2.
The OCI hold remained in place. The verifier stopped at
[`_validate_target`](../../../protocol/E10-owner-P1/attestation_live.py#L49)
before creating the fresh challenge. Both the local GPU UEID and the
digest of its UUID differed from the frozen enrollment. The VM identifier
matched. This comparison says nothing about the validity of a fresh
SNP or NRAS proof. Neither proof was acquired for this attempt.

The observer recorded six events through withdrawal, zero drops and
zero successful executions. All five release and denial markers were
false. Both cleanup reads were empty. No key delivery or inference was
observed. The incident provides no owner verdict and cannot count as
case 5 or either missing-proof case. Positive observer validation remains
outstanding. The grant and withhold device probes had valid signed T
results and returned 0 and EPERM respectively. They are separate diagnostics.

The [P7 follow-up](P8-prior-check.json) identifies the failed command as
`bpftool -j link show`. Its exit code was 255. The cause remains unknown.
The P8 rollout verified the previous restoration on a distinct boot.

### Preparation times

| Reservation | Opened to switch | Cache stage to verification |
|---|---:|---:|
| P4 | 334 s | 235 s |
| P6 | 331 s | 227 s |
| P8 | 188 s | 71 s |

The P8 controller ran the file scan alongside the device checks. It read
all 44 files in 178.369 s and reused zero bytes. After the other work,
the remaining wait for the scan was 65.735 s. The interval from opening
to the application switch was 143 s shorter than in P6 with the same
application profile. These are individual runs. The comparison excludes
boot, deployment, restoration and release.

The original controllers and binaries were verified before shutdown.
The independent monitor confirmed deallocation at 09:51:19 UTC on
19 December 2026 and the final Azure instance view agreed at 09:51:33.
The controller recorded 601.33 s at USD 6.98 per hour, an estimated
USD 1.1659 for P8 and USD 5.6839 across P1 through P8. These estimates
cover compute time only.

The public replay checks the redacted attempt, chronology, table links,
diagnostic outcomes, timings, restoration and cost arithmetic. Repeating
the signature, identity, assignment and observation checks for P8 needs
the private originals. Their file digests commit to the recorded inputs.

### Early device comparison after P8

The [offline replay](P8-identity-replay.json) uses the UUID and local NVAT
claim saved at identification in each reservation. Every application
mapping agreed with the respective local observations. All four VM
identifiers matched the frozen VM identifier. Four distinct GPU UUIDs
and four distinct UEIDs were observed. Only N10 matched both enrolled
values. These observations depend on the host for process and device
assignment. They do not establish physical migration.

The [updated controller](../../../protocol/E10-owner-P1/r214_identity.py)
uses one bounded UUID query over the existing tunnel before transferring
images, starting the model scan or changing the guest. If this check
passes, the normal concurrent scan and device checks proceed. The
controller reuses the existing NVML and local NVAT outputs to check
both identifiers before the device probes. Neither check can grant
access. The original owner freeze, fresh challenge, external verification
and OCI decision still apply. An unavailable UUID and a mismatch have
distinct diagnostic records.

On the archived inputs, the first check would stop P4, P6 and P8.
This is a replay of UUIDs observed later in those boots. The earlier query
and any additional time savings have yet to be measured on hardware.
A new reservation alone cannot ensure the enrolled GPU will be assigned.
Using a different approved device requires a separately authorized
enrollment and a new frozen study before collecting measurements.
Never replace the reference with the live observation during a test.

For a new private build, call
`r214_identity_stage.install(controller, series_name, formal_root)`
after staging the series and adapter and before sealing the controller.
The private replay stages temporary copies of the P8 entry points.
It never imports them or starts a session. The public tests use synthetic
inputs. Run these commands from the campaign root, with the last command
restricted to operators who have the archived originals.

```sh
p=protocol/E10-owner-P1
r=experiments/HCPU/E10-owner-P1
(cd "$p" && python3 -B -m unittest -q r214_identity_test r214_preflight_test)
python3 -B "$p/r214_identity_replay.py" "$STATE" "$FORMAL_P1" "$r/P8-preflight.json"
```

### Offline enrollment review

The [eight diagnostic records](P8-enrollment-review.json) explain why
changing a GPU reference alone would leave the original verifier unable
to accept the later acquisitions. Each row represents two device probes
with distinct requests, challenges and signed T reports on the same boot.

| Probe pair | VM identifier, PCR, AK and T key | GPU UUID, UEID and certificate chain | AMD VCEK | Active NRAS signing keys outside the original set |
|---|---|---|---|---:|
| N10 | Same | Same | Same | 0 of 2 |
| P4 | Same | Different | Different | 2 of 2 |
| P6 | Same | Different | Different | 2 of 2 |
| P8 | Same | Different | Different | 2 of 2 |

The original fixed pins reject both proof families for the six later
diagnostic records. This is a retrospective compatibility check. The P8
application attempt itself stopped before challenge creation. It collected
no application proof and supplies no hardware refusal for cases 4 through 7.

The [reviewer](../../../protocol/E10-owner-P1/enrollment_review.py)
compares both observations to the frozen VM and software requirements.
It checks each active NRAS signer against the exact intermediate certificate
from the committed N10 pilot JWKS, certificate time and key usage. It checks
the active public key against both the JWKS and the verifier. Other keys in
the snapshot gain no authority. The [Go replay](../../../protocol/E10-owner-P1/enrollment_snapshot.go)
uses the campaign platform library with embedded AMD roots to check the VCEK
chain, chip identity, TCB, report, vTPM proof, GPU evidence and T signature
at the recorded signature time. Each pair includes a grant and a withheld
operation, distinct probes on a single boot with at most 180 seconds from
the first issuance to the second signature. This limit applies to the
offline review. The original proof age limits still apply individually.

All eight records pass the signature checks with their recorded material.
Historical replay cannot refresh revocation status, reproduce a live TLS
exchange, independently witness physical assignment or grant owner approval.
No original anchor, application result or active controller was changed.

The [separate CPU exercise](P8-enrollment-cpu.json) uses the measurement
values from the P8 device diagnostics with ephemeral test principals. OPA,
OpenBao Transit, policy derivation and the agent comparison ran locally.
Proof presentation, device state and application starts were simulated.
All seven routes and 17 additional checks matched the expected results.

A new owner revision would need to state whether the independently
verified H100 assigned to this VM is eligible. A permitted enrollment
would precede the six measurements, use separate probes and freeze one
exact identity and one owner plan for the whole series. Issuer validation
must stay independent of the Pod. A change of device during measurement
must stop the series. No application request can approve its own reference.

The public verifier checks source commitments, links to the six later
diagnostic receipts and the reported outcomes. Operators with the original
records can reproduce the signature review from the campaign root.
Use a fresh private output directory and a Go module cache populated for
the existing platform module. The optional CPU phase uses the tool directory
produced by the CPU rehearsal. Randomized test identifiers change each run.

```sh
p="$PWD/protocol/E10-owner-P1"
r="$PWD/experiments/HCPU/E10-owner-P1"
(cd "$p" && python3 -B -m unittest -q enrollment_test)
(cd protocol/HCPU-Trust-20261217/platform &&
  GOPROXY=off go build -mod=readonly -trimpath -o "$PRIVATE_CHECKER" "$p/enrollment_snapshot.go")
python3 -B "$p/enrollment_replay.py" "$STATE" "$FORMAL_P1" "$PRIVATE_CHECKER" "$PRIVATE_OUTPUT" --cpu-tools "$CPU_TOOLS"
python3 -B "$r/verify.py" --opa "$CPU_TOOLS/opa"
```

### Signing keys during a reservation

The [issuer replay](P8-issuer-replay.json) separates NVIDIA service keys
from hardware identity. Its [selection code](../../../protocol/E10-owner-P1/enrollment_roster.py)
retains only identical key entries present in both controller-side JWKS
snapshots with a verified certificate at the second signed observation.
The list includes the public key fingerprint and a commitment to the
entire certificate entry. An application cannot add a key. The selected
entry must still pass certificate checks at issuance and verification.
The existing verifier checks each token, nonce and exact device identity.
When GPU evidence is absent the issuer routine does not read a key set.

The hypothetical lists contain 24 eligible keys for N10, 29 for P4,
32 for P6 and 32 for P8. Both diagnostic signers are included in each
respective list. Four distinct signers cover the 46 archived N10
application evidence pairs. The two N10 diagnostics precede all 46.
The historical tests also verified the VM-only and GPU-only subsets
of all 46 pairs. The omitted family remained absent. A signer outside
the list, a changed certificate entry and a different GPU identity each
failed the relevant check. This review grants no trust to a new device
and makes no prediction about future issuer availability.

Run the additional checks using the same private inputs and checker.

```sh
(cd "$p" && python3 -B -m unittest -q enrollment_roster_test)
python3 -B "$p/enrollment_roster_replay.py" "$STATE" "$FORMAL_P1" "$PRIVATE_CHECKER" "$PRIVATE_OUTPUT/issuer.json"
```

## P9 preparation and enrollment revision

[Network series N10](../E10-network-20261219-N10/README.md) is closed.
Its 10 formal trials concern the fourth lot after a network violation.
E10-owner-P1 concerns first application execution. P9 covered all six
hardware cases in that study.

The [P9 controller](../../../protocol/E10-owner-P1/series_p9.py) uses a
new enrollment rule for one reservation, following the P8 acquisition
incident. The [preparation record](P9-preflight.json) preserves the
original parent freeze, P8 attempt, workload, OCI images, rights,
operator build and expected outcomes. The CPU reader result belongs to
the parent protocol. It does not certify hardware under this revision.

The enrolled device can differ from N10. The enrollment must use the same
VM identifier, approved VM measurement and PCRs, AK, T key, GPU model,
driver, VBIOS and algorithm. The existing diagnostic grant and withhold
probes must independently verify on the same boot, node and device.
The platform verifier checks the AMD chain, chip and TCB, report, TPM,
GPU and signed T. Both probes must agree on the new VCEK, GPU UUID,
UEID and certificate chain. A new VCEK on this VM can be accepted only
through that verification. The NVIDIA key set is restricted to certified
entries shared by the two issuer snapshots. Every presented GPU proof
is checked against the exact entry and the enrolled device.

The [enrollment code](../../../protocol/E10-owner-P1/session_enrollment.py)
requires a unique signed record before the application switch. The
private controller uses the pre-enrolled lab model-owner key under a
separate signature domain. It binds the active lease, session, boot,
diagnostics, device, issuer list, plan and parent freeze. Each reservation
ticket retains the signed freeze digest. The adapter verifies the
commitment before OPA and checks the actual Pod assignment again before
the fresh challenge. No subsequent case can enroll a replacement.
No diagnostic attestation is submitted in a formal application case.
The original requirement for a fresh challenge and the exact missing
proof semantics remain in force. There is no fallback to N10.

[Private replay](P9-rehearsal.json) reproduced the P8 target rejection
under its original pins. The staged controller passed the same target
check under the proposed enrollment, verified both complete diagnostic
pairs and each single-family subset, and ran all six OPA profiles with
a disposable signing identity and simulated lease. The first offline
build rejected extra signed session fields in the platform comparison.
The corrected build verifies session scope separately from the original
platform fields. The [supervisor simulation](P9-simulation.json) covers
386 local checks. Preparation creates zero formal observations and
cannot demonstrate either a launch or a refusal on hardware.

To verify the revision, run the following from the campaign root.
The final command needs the restricted P8 records, local enrollment
baseline, P9 tool directory and staged P9 controller. It writes one new
redacted rehearsal report and cannot start a VM.

```sh
p="$PWD/protocol/E10-owner-P1"
r="$PWD/experiments/HCPU/E10-owner-P1"
(cd "$p" && python3 -B -m unittest -q session_enrollment_test rollout_p9_test)
python3 -B "$r/verify.py" --opa "$CPU_TOOLS/opa"
python3 -B "$p/session_rehearsal.py" "$P9_CONTROLLER" "$P9_TOOLS" "$P8_ARCHIVE" "$H0_BASELINE" "$NEW_REPORT"
```

## P9 acquisition

The [signed enrollment projection](P9-enrollment.json) records the PCR
reference and GPU UEID digest fixed before case 2. A new boot was checked
against P8 restoration. Both qualified probes preceded enrollment and the
application switch. The signature, device identity and lease binding were
verified privately against the original owner key. No raw UUID, UEID,
session identifier, launch token or data key is published.

The [hardware summary](P9-summary.json) includes only independently
replayed cases. For the map checks the controller recorded one identity
at session scope. The original replay expected a per-attempt copy.
The [session adapter](../../../protocol/E10-owner-P1/replay_map_scope.py)
compares both controller snapshots, the qualified table set, the running
agent, boot and observation, then supplies the exact archived bytes in a
temporary read view. Original files and validation criteria are preserved.

Public replay reconstructs the six owner profiles from the registered
reference digests, verifies the plan commitment and checks each recorded
OPA answer. Signature verification, signed table transitions, the
independent execution observer and inference evidence require the private
originals. The device-to-process link also relies on host observations.

## P9 results and closure

The [results index](results.json) separates expectations and observations.
The [session ledger](P9-session.json) links the decisions, timing files and
archived receipts. P9 used the signed per-reservation enrollment described
above in place of the parent protocol's fixed N10 device identity. The
reference was fixed before any formal hardware request. Earlier attempts
and acquisition failures retain their original records.

All six requests passed live OPA. OpenBao Transit signed D for the held
Pod. The operator derived P and the agent independently checked the
derivation and the authenticated component observations. The two existing
assignment fields still carry the same assignment digest. The signed T
binds enrollment separately. The enriched policy adds owner-selected
PCR and GPU UEID references, a freshness limit below 50 seconds and
mandatory presentation of both proof families.

* Cases 2 and 3 each had one observed launch, one key release, GPU activity
  and ten verified outputs. The two output digests differ. This test checks
  completion and attribution, without requiring identical generated text.
* Cases 4 and 5 changed one required reference at a time on the same host.
  Both proofs remained valid. The agent denied on the selected reference.
* Cases 6 and 7 omitted one proof family after collection. The other proof
  was verified against the fresh challenge. No complete pair was presented.
  The GPU-only observation in case 7 cannot establish joint VM assignment.
* For all four denials the agent withheld the OCI release. The signed
  refusals and independent observations through removal showed zero
  application starts, zero key releases and zero inference outputs.
  No observer records were dropped in any of the six cases.

This is one functional observation per case. The results address first
execution only. They do not measure interruption of active CUDA work.
The public verifier with `--opa` re-executes the CPU decision and checks
reconstructed hardware answers. Full hardware replay uses the private
originals. Run `python3 -B -m unittest -q publication_test` in this
directory to exercise the publication checks.

On 19 December 2026 both controllers were restored and their original
images and binaries checked before shutdown. The independent watcher
confirmed deallocation at 10:48:14 UTC. Azure instance view confirmed
`PowerState/deallocated` at 10:48:24 UTC. The controller measured 1,028.54 s
at USD 6.98 per hour, or USD 1.9942 for P9 and USD 7.6781 for P1 through
P9. These are elapsed-time compute estimates. Preparation from opening
to the switch took 196 s compared with 331 s in P6 and 188 s in P8.
The concurrent scan verified 44 files in 185.511 s, overlapping other
checks and leaving 70.718 s to wait. It reused zero cached bytes.
