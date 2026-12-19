# R2.14 — P1 owner conditions before inference

One CPU access decision has been measured. Hardware cases remain open.
This extension is independent of the closed N10 network trial set.

| Case | Expected | Observed | Bench |
|---|---|---|---|
| 1 | Unentitled reader refused | RequestNotAuthorized • R214-P1-01-18297da80397 | CPU, real OPA |
| 2 | Control grant | Pending | H100 |
| 3 | Enriched grant | Pending | H100 |
| 4 | VMReferenceMismatch | Pending | H100 |
| 5 | GPUReferenceMismatch | Pending | H100 |
| 6 | GPUProofMissing | Pending | H100 |
| 7 | VMProofMissing | Pending | H100 |

The [protocol](../../../protocol/E10-owner-P1/PROTOCOL.md) and [input commitments](freeze.json)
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

[P2-build.json](P2-build.json) records the current candidate. The earlier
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
were simulated. The actual container and physical GPU remain to be tested.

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
