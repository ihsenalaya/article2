# H0 A11 | Output verification before controlled shutdown

A11 is a separate qualification of the synchronous single-GPU Qwen workload on the existing confidential H100. The previous [A10 observations](../../experiments/HCPU/H100-launch-20261218-A10/README.md) remain unchanged. The new reservation applies to H0 alone and covers a maximum of 60 minutes and USD 7 of compute, including at least 15 minutes reserved for deallocation. No E10 key or data release is performed.

## Fixed inputs and intervention

The reference is Transformers and the required engine is vLLM 0.34.0. The comparison uses the [A10 runtime and model](../H100-launch-20261218-A10/README.md), BF16, the same tokenizer and prompt token IDs, CUDA synchronization and finite-score checks, one greedy output token per input and a single GPU. The image, application model code, GPU rights, signed decision and report formats, evidence verifier, checkpoint and full report acceptance criteria are unchanged. The application wrapper, controller and their pins change.

In A10, six denied file opens followed withdrawal of D. The A11 intervention separates a live device sample from the end of Python cleanup.

1. With the verified policy in effect, the application stages the exact numerical output and records CUDA identity. The observer checks the running Pod, live host PID, GPU membership, device certificate continuity, PCI address, full GPU UUID and report nonce. A read-only acknowledgement of the output digest lets the process enter Python shutdown. This message never authorizes inference or key release.
2. An observer registered before importing either engine runs after callbacks subsequently registered by the model libraries. It rejects unraisable errors. The pre-existing signed report checkpoint follows the matching output and marker. The collector checks the same container before and after the checkpoint. Deadlines, positive live receipts and the strict worker timestamp test still apply.
3. After the controller requests revocation and Pod deletion, the observer acknowledges SIGTERM on the existing output stream and uses an explicit process exit. This deliberately avoids additional interpreter and native shutdown work after withdrawal. It tests a controlled termination protocol. It does not characterize arbitrary native finalizers, a long-lived API service, or preemption of an executing CUDA kernel.
4. The collector retains the original CRI log through Pod deletion and checks the unique terminal acknowledgement. It checks all reports including those after withdrawal, rechecks the empty tables and submits the captured GPU proof to NVIDIA. The external verifier checks the subsequent CPU/vTPM quote with the output challenge. The CUDA observation and CPU quote are not simultaneous. The public export commits to the private inputs without exposing signed tokens or access material.

A device test must show success with permission and an attributed EPERM with the targeted permission withheld. The negative control must have a valid report of the violation. Both numerical runs require all four answers, no denied operations, no missing signatures or reported loss, a valid, conforming report sequence through shutdown and both output checks. A revoked, conforming suffix is allowed only after the checkpoint. Early revocation, violation and unknown authorization fail the gate.

The single lease owner permits at most one replacement **pair** for specified technical failures, following clean-table, identity, isolation, liveness and remaining-time checks. Separate reservations and files are required. No scientific failure becomes a retry, and no data are pooled. The independent shutdown schedule and the absolute deadline remain in force across attempts.

## Reproduce the checks

Use a complete checkout, Python 3.12 and the dependencies of the earlier H0 recipes. Run from the repository root on Linux for signal tests.

```sh
set -eu
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol/H100-launch-20261218-A11"
e="$c/experiments/HCPU/H100-launch-20261218-A11"
(cd "$p" && sha256sum -c SHA256SUMS)
(cd "$e" && sha256sum -c SHA256SUMS)
python3 -IB "$p/test_a11.py"
python3 -IB "$p/test_export11.py"
python3 -IB "$p/replay11.py"
python3 -IB "$p/summarize11.py" | cmp - "$e/counts.csv"
```

The public replay regenerates the signed stack inputs, checks the published commitments and recomputes the per-Pod counts. The process fixture runs the generated observer with a dummy result and a local acknowledgement file. It exercises normal termination, a callback failure, a missing termination signal and an incorrect digest. It does not operate a GPU.

The independent historical signature check uses the archived reports and original P-256 verifier against each signature's issue time. It does not re-establish live freshness. A separate set of live receipts records verifications before withdrawal. The private check requires the original controller dependencies, signed materials, issuer evidence and keys pinned by that controller. Run H100-launch-20261218-A9/review9.py with the private session directory and original verify-evidence executable, compare the emitted JSON to the preserved review.json, and run export_private.py with the private session directory. Its stdout must match the published events.json exactly. No secret, raw device token, model weights, credential or access path is included here.

The hardware checks establish a scoped single-device observation under the trusted host and controller assumptions. NVIDIA identifies a UEID. The host supplies the UUID, PCI address, process membership and kubelet assignment. NVIDIA does not sign the Kubernetes allocation or certify inference semantics. The elementary bundle and comparison tools retain their conservative flags. The historical replay alone does not assert hardware verification or authorize a key. E10 remains a separate protocol and authorization.

[Result and evidence](../../experiments/HCPU/H100-launch-20261218-A11/README.md)

The additional private script nras_history.py takes the ledger directory and emits the redacted nras.json projection. It uses the R7 project.py verification code with temporary copies of the original issuer keys, timing files and responses. The public replay also checks the one-to-one mapping between that projection and the ten challenge commitments. No replay renews a challenge.
