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
