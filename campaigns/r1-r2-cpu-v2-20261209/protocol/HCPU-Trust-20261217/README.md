# RuntimeGuard signing rehearsal for confidential GPU workloads

**Local software qualification, 17 December 2026. Hardware approval remains false.** Base tree 0985d2a1bd58667f6265f96e059b9016022b6d1a. No measurement from this rehearsal enters H0 or E10.

## Scope of the implementation

- D still uses Ed25519. The original signed T payload omits both added fields at their zero values. Existing Ed25519 reports remain verifiable. The new signature identifier is `ecdsa-p256-sha256`. Signatures encode low-S r and s as two 32-byte big-endian integers. The payload digest is SHA-256 of the canonical JSON. The digest actually signed is SHA-256 of `RuntimeGuard/T/P256/v1`, one zero byte, and that same JSON. D and T are different objects.
- In Linux agent TPM mode, `--tpm-pin-file` selects a protected, externally provisioned request record. It excludes both software key sources. The agent requires active BPF-LSM. It uses /dev/tpmrm0 and a pre-existing persistent TPM handle. The untrusted Pod must have no access to the TPM or the pin directory. A missing pin prevents emission, with no software fallback. Atomically replace one request at a time. This profile covers one pinned leaf at a time and cannot serve as a general multi-tenant deployment. No provisioning action is invoked.
- The verifier supplies the TPM Name, independent PCR composite, node, Pod UID, leaf, generation, D/P digests and context digest. The T key is TPM-generated and fixed to the TPM and parent. Signing requires an actual PolicyPCR session. SHA-256 PCRs 0, 2, 4 and 7 are a laboratory profile. An approved measured-boot reference must be specified independently for hardware. The test initializes a disposable emulator with zero-valued PCRs. Never adopt those measurements on hardware.
- The agent selects the pinned leaf for counters and identity. The legacy Pod aggregation path is unchanged. An unreadable or reset loss counter yields a signed lossUnknown flag and incomplete status. Verify both valid and authorized_and_compliant. The latter is a separate description of authorization and behavior and may be true even for an invalid signature.
- `verify-evidence` accepts either the legacy Ed25519 pin or `--p256-public-hex` (SEC1 uncompressed) together with `--trust-binding-sha256` computed outside the Pod. The P-256 pin alone cannot prove TPM provenance. A process exit code of zero is insufficient for release.

## Attestation evidence and limits

A session challenge commits to session and verifier nonce, the T key Name, recipient fingerprint, D and P, node and workload identity, image and model, and GPU and allocation identities. The request digest also commits to the CPU/GPU evidence, exact TPM quote and certification, lot, sequence and distinct release challenge. The verifier retains the original byte strings. Reconstruct the digests with Session.Challenge, Session.Binding and Bundle.DigestInputs in the supplied Go code.

| Component | Check executed | Boundary |
|---|---|---|
| AMD SEV-SNP | Public [Milan fixture](https://github.com/google/go-sev-guest/tree/v0.15.0/verify/testdata), VCEK chain, HWID, TCB, report signature and expected report data, dated verification at 2023-01-01. Wrong root, modified signature, measurement, data, certificate and time rejected. | Offline roots, no current revocation status. This recorded VM has no relationship to the emulator or the intended GPU. |
| Azure HCL | Strict version-2 header, lengths and digest of exact runtime claims, extraction of a unique RSA HCLAkPub and VM configuration checks following [Microsoft's format](https://learn.microsoft.com/en-us/azure/confidential-computing/guest-attestation-confidential-virtual-machines-design). | Synthetic parsing checks. A synthetic AK substituted into the signed AMD record is rejected. No authentic Azure HCL plus fresh AK was available. |
| TPM | Real TPM2 commands executed by swtpm. A restricted RSA AK signs Certify and Quote. Verification checks the key Name and public attributes, both signatures, nonce, boot continuity, approved selection and PCR digest. A changed PCR 7 prevents further signing. | This tests the software TPM. A production key requires authenticated enrollment, acceptable firmware, event-log replay, independent clock, evidence of exclusive use and a validated hardware PCR selection. |
| GPU | Offline checking of a pinned signed aggregate JWT and a single GPU JWT using a narrowly defined [Hopper claim profile](https://docs.nvidia.com/attestation/quick-start-guide/latest/attestation-examples/hopper_single_gpu.html). Includes challenge, time, issuer, device digest, UEID, firmware, driver, OCSP and RIM verdicts. | Signed test fixtures only. The profile assumes SHA-256 of the compact device token. Validate the installed verifier's token encoding, signing algorithm and authenticated key rotation on genuine evidence. No SPDM report was collected or directly verified and no external service was called. |
| Kubernetes | The actual CRD was installed in an isolated kind cluster. Both algorithms were retained and an unsupported value was rejected. The Job ran with no service account token, a read-only root filesystem and no additional capabilities. | The agent unit uses a fake Kubernetes client and synthetic policy and counter values, including a simulated real-mode field to exercise the receiver. No kernel hooks or GPU devices were used by this Job. |
| Test KBS | Distinct temporary X.509 roots issue lab CPU and GPU receipts. A test-only broker checks these, the certified signing key, quote, independent executable verdict, T and recipient possession. One ephemeral key is wrapped under RSA-OAEP and recovered. Duplicate redemption is refused. | The test broker is compiled only in tests. No production service, genuine GPU assignment, live OpenBao flow or durable multi-session ledger was qualified. A refusal of a second delivery cannot revoke a key already obtained. |

The platform module ties the checks together in Expected.CheckSignatures. The entry point `check-bundle` reads a verifier-owned pin file and an untrusted evidence bundle using the types in platform/check.go and platform/bundle.go. It accepts a separately authenticated SHA-256 pin and no time override. It never requests a key, provisions a TPM or retrieves certificates. It always reports hardware_verified=false and may_release=false. Partial inputs are rejected. There is no successful joint hardware fixture.

## Conditions still open

Before considering H0, independently authenticate the expected VM and keys. Bind CPU evidence to the AK with measured-boot and current revocation checks. Verify the actual TPM key profile and approved PCRs. Bind the attested GPU UEID to the assigned GPU and workload through independent allocation evidence. A shared challenge alone cannot do this. Require fresh CC-ON and readiness evidence, native enforcement and real vLLM inference. Integrate the independently verified policy, release ledger and authenticated KBS outside the GPU node. Keep the hardware authorization and automatic shutdown requirements separate.

## Reproduction

Use an isolated Linux amd64 checkout with Go, Python 3 and a populated Go module cache. The build downloads and checks the public envtest 1.29.0 archive if KUBEBUILDER_ASSETS is unset. Set that variable to the verified extracted controller-tools/envtest directory and set GOPROXY=off for a cached offline replay. Run from the repository root with a fresh output directory outside the checkout.

```bash
s=campaigns/r1-r2-cpu-v2-20261209/protocol/HCPU-Trust-20261217
out="$(mktemp -d)/run"
bash "$s/prepare.sh" "$out"
docker build -t rg-trust:local17 "$out/build"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=32m rg-trust:local17
```

The Dockerfile resolves public Debian package metadata at image build time. For exact replay retain the image ID and package versions. The software TPM uses disposable storage. The Docker and kind tests exercise the same cases. Count them once. For the separate cluster check, use a fresh PowerShell process on Windows with the same locally built image in Docker Desktop and kindest/node:v1.35.0 cached.

```powershell
pwsh -NoProfile -File campaigns/r1-r2-cpu-v2-20261209/protocol/HCPU-Trust-20261217/kind.ps1
```

The script generates a unique cluster name and a private kubeconfig, checks for loopback and removes that cluster on exit. Never substitute an existing kubeconfig. The explicit test flag RG_TEST_SWTPM is set only by run.sh in the disposable container. The tests extend PCR 7 only on that emulator.
