# E10-owner-P1 — two extensions of the enriched control

Both extensions use [case 3](../../experiments/HCPU/E10-owner-P1/03/review.json)
from [P1](../E10-owner-P1/PROTOCOL.md) under the signed
[P9 enrollment revision](../../experiments/HCPU/E10-owner-P1/P9-enrollment.json).
P1-A and P1-B label two observations. They introduce no new owner profile,
Rego policy, reference variant, workload, or authorization grant. P9 is the
historical reservation. The original cases and counts are closed.

## Common baseline

The parent commit is `6c25680cb6b79bfa2735350626e75a556ee8a453`. The
[preparation record](../../experiments/HCPU/E10-owner-P1-extensions/preparation.json)
binds both observations to the same historical D and P, generation, owner plan,
model and image, rights, and OPA revision. The original P1 Rego and controller
are imported unchanged. The enriched profile requires a valid VM and GPU
pair, matching PCR and UEID references and age strictly below 50 seconds.
The assignment and owner references remain separate.

“Same P1” means the same enriched owner requirements and workload. Within
an acquisition both observations must refer to the same Pod, D, P, generation
and enrollment. A future acquisition needs fresh identity checks, signatures,
challenge and an independently verified enrollment under the P9 rule.
Historical grants cannot authorize a new session. Record any changed device
reference separately. An observation with a changed enrollment cannot be
described as an identical historical device. Keep the parent archive immutable.

## Questions and evidence boundaries

| Extension | Question | Available control | Unmeasured endpoint |
|---|---|---|---|
| P1-A | Does the effective policy stay bound to the signed owner decision? | Compare the operator projection with six archived observations for one object. Keep status distinct from spec. | Authorization of an API write and its effect on the enforced policy |
| P1-B | Does another action after admission have its own authorization? | Link the admitted workload to the signed T commitment, guarded first lot and verified outputs. Check fresh launch decisions on CPU. | Authorization and process outcome for an additional action in the Pod |

Distinguish a Kubernetes authorization decision from a RuntimeGuard decision.
An API denial alone cannot establish agent enforcement. The launch rule
evaluates a request to start a workload. It does not decide access to
`pods/exec`. The ordinary KBS delivery and the owner's launch decision
are different observations. Neither proves permission for another process.
A missing record, a timeout or a closed Pod does not establish a denial.
The two additional endpoints stay null in this preparation.

## Offline use and scope for a later H100 control

1. Reuse an independently verified, ordinary P1 case 3 acquisition. The
   original private verification covers D, derivation, attestation, T,
   guarded delivery, the execution observer and cleanup. Reject incomplete
   acquisitions. Require a consistent object ID and generation across the
   available observations and preserve the enrollment and workload pins.
2. On restricted storage call `observations.project_verified` on that
   case's verified folder, enrolled plan, projected row and matching
   context. This reader compares the first two recorded policy reads,
   the selected policy, the active object, the final sample and withdrawal.
   It expects exactly one matching object in each read. A missing or
   nonmatching sample is inconclusive. The samples do not certify every
   point in the intervals between them. The digest of the complete
   canonical spec is distinct from the policy hash in the P1 trace.
3. Link the same case's verified report and first guarded lot to the
   historical row by their hashes. Preserve the observed counts only.
   Host observations contribute to GPU-to-process attribution.
4. Keep each future result under a fresh attempt ID and a separate
   output location. Confirm cleanup, restoration and independent GPU
   deallocation under the parent procedure. The offline reader cannot
   allocate a VM or change cluster state.

The shared CPU control uses three distinct signed test requests with
disposable identities. Case 1 supplies the reader identity path with
the exact same requirements as case 3. The owner, reader and owner
requests use the original launch policy. No D for production is issued
by this replay. No Kubernetes API or in-Pod action is performed.

The public checker validates parent file commitments and recomputes
the launch decisions. Original private snapshots and the parent private
verification are required to independently reproduce the archive
comparison. There are no new H100 observations in this directory.
