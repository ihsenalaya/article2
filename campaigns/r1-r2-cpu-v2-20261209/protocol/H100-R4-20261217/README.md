# H100 R4 · Signed NVIDIA entitlements and application-level verification

**Offline engineering evidence only. H0 and E10 remain closed.** This exercise uses the image reference and model metadata frozen in [R3](../H100-R3-20261217/README.md). No inference, GPU allocation, VM, real OpenBao call, kernel observation or key release is represented by these fixtures. No historical run contributes an observation to this exercise.

## Question and method

Can the native operator, worker and verifier agree on an explicitly signed permission for one NVIDIA device? How does the verifier handle a genuine signature on an adverse report?

The previous Python laboratory convention sorted JSON keys before signing. RuntimeGuard verifies the Go serialization of the typed payload in declaration order. The same fields can therefore yield different signed messages. The offline adapter `operator/cmd/gpu-decision` emits the base64 encoding of the exact Go bytes for Transit. It assembles the annotation only after verifying the response against the pinned Ed25519 public key and key version. The harness constructs synthetic Transit replies with an ephemeral private key. The separately computed canonical hashes still use sorted keys. No service credentials are involved.

The optional `gpu_access_request` binds the assignment digest and explicit device list to D. The NVIDIA profile requires a GPU UUID, node, Pod UID, Pod specification digest, NVIDIA runtime class, image and model pins, enforce mode and default denial. Device paths are exact. The operator and the worker independently reconstruct P. The CRD includes the GPU UUID and assignment digest. The worker rechecks the verified policy material immediately before generating the plan. A generic Pod-wide plan is rejected for this profile. The specialized planner accepts a separately verified, fresh application leaf and generation. Its caller must authenticate that observation. A struct supplied by the test is only a placeholder.

Two independent fictitious Pods and processes use the same synthetic GPU and image. The only device permission removed for the second arm is `/dev/nvidia0`. Both retain the control and UVM nodes. The Python checker recomputes policy material, trace hashes, plan defaults, target cgroup, file and device paths, and path hashes. The native report verifier recomputes the policy hash even if the derivation label is unchanged. For the typed profile it requires a pinned P-256 key and a report age of at most 15 seconds. The ephemeral report signer uses software. The simulated binding and nominal report fields carry no certification or attestation.

## Observations

| Check | Expected and observed result | Scope |
|---|---|---|
| Signature encoding | Native payload accepted in both arms. Sorted payload and wrong key version rejected. | Local signatures and simulated Transit envelopes |
| D to P and plan | Target present only for the grant. Altered policy, assignment, generation, UID, cgroup, signature and expiry rejected. | Fake Kubernetes client and in-memory translation |
| Signed T | Grant returned `valid=true` and `authorized_and_compliant=true`. The simulated violation returned `valid=true` and `authorized_and_compliant=false`. A 15-second report passed and a 16-second report failed. | Tests supply both reports. No TPM was contacted. |
| Device observations | Attribution requires an LSM denial, matching negative syscall return and EPERM. A successful open survives a contradictory denial log. Missing records cannot complete the pair. | [Synthetic trace tests](test_device_controls.py) use normalized fields. Their collector and authentication are outside this exercise. |

The [regression inventory](evidence/regressions.json) lists 54 top-level Go tests and 33 Python tests. The additional [paired integration replay](evidence/results.json) records 57 Go pass labels, including parent tests and subtests. It also checks seven independent Python alterations per arm. These counts describe software coverage. They are separate from physical trials. [Clean replay output](evidence/replay.txt) excludes random keys, signatures and temporary paths.

## Reproduction from the repository root

Use Go 1.25.0 with the dependencies of both modules already cached, Python 3.12.14 and cryptography 50.0.2. The recorded environment was Windows amd64. Use a short extraction path if path length is constrained. The script runs Go tests with one worker, a 128 MiB soft memory limit, downloads disabled and vet disabled. Temporary overlays exercise the native packages without installing services. The controller selection is limited to TestApply and the R4 overlay. The replay compares the test inventory and regenerated normalized paired result against the checked files.

```powershell
python -B campaigns/r1-r2-cpu-v2-20261209/protocol/H100-R4-20261217/replay.py
```

The [checksums](SHA256SUMS) cover repository-relative Git bytes for the changed sources, R4 files and two R3 metadata inputs. Check the Git archive with LF line endings. Signatures and wall-clock timestamps are regenerated on every replay.

## Remaining work before hardware use

1. Validate the real Transit service and independently distributed pins. Connect the host allocation verifier and the mandatory K3s NVIDIA OCI gate. The production reconciler has no authenticated source for the specialized planner. The earlier R3 harness is separate and does not consume this profile. A rejected plan alone does not demonstrate a blocked application.
2. Authenticate the fresh GPU assignment, boot, session, recipient and certified signing key. Require an external verifier and hardware evidence. The software bindings used here cannot establish the chain.
3. Verify all four full weight files and the installed vLLM, CUDA, Torch, Transformers and tokenizer environment. Profile required paths using the selected image. Synthetic paths and model metadata do not authorize deployment.
4. Check the actual BPF-LSM links, per-leaf configuration and rules, zero-loss evidence, startup order, device effects and synchronized inference on an explicitly approved bench. Demonstrate independent export and shutdown before any billable test. No fallback to audit or automatic engine change is permitted.
