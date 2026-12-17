# Offline test record · 17 December 2026

The clean Linux build used Go 1.27.5, envtest Kubernetes 1.29.0, Docker Desktop Linux, swtpm 0.7.1, libtpms 0.9.2, kind 0.29.0 and Kubernetes 1.35.0. All three Go modules passed go mod verify and go vet. The test binary runs under an unprivileged user with a temporary TPM state directory. See the [reproduction procedure](../README.md).

| Suite | Passed top-level tests | Skipped in that invocation | Evidence |
|---|---:|---:|---|
| Agent | 75 | 5 | results.tsv |
| Operator, API and commands | 54 | 0 | results.tsv |
| External platform checks | 5 | 0 | results.tsv |
| Standalone TPM exercise | 2 | 0 | docker.txt |
| Same TPM exercise on kind | 2 | 0 | kind.txt |

The first three rows total 134 top-level passes. Individual subtests appear separately in the TSV. The two container runs reproduce the same cases. Each executes TestSigningSourceExcludesMixing again and adds TestTPMChain, which was skipped in the normal Go invocation. TestTPMChain has 39 passing subtests plus checks in its parent. The other four skipped tests are TestDenyOverrideLSM, TestGuestAuditLoad, TestApplyPlanReplacesKernelRules and TestGuestLeafCleanup. They require a disposable kernel guest or real eBPF capabilities. These results establish no live kernel enforcement.

The raw electronic outputs retained here omit workstation-specific setup messages. The EFI boot state, assignment and GPU identity were not observed. No hardware session ran. The arbitrary re-signing of test inputs in the lab is possible because the fixtures use fresh test roots. The production trust model requires separately authenticated roots, hardware endorsement verification and an independent assignment observation. Neither a test issuer nor a shared nonce proves that assignment.

## Diagnostics retained

- A preliminary kind schema fixture used a bare sha256 value. The CRD rejected it as expected for a field requiring the full image name and digest. The fixture was corrected and the CRD pattern was preserved. The disposable cluster was removed. The final clean run accepted both supported signature formats and rejected an unsupported algorithm.
- A preliminary incremental build included a stale copy of the TPM package in the scratch operator directory. The clean reproduction procedure copies modules into a new directory and supplies verified envtest binaries. The final controller suite executed its two specifications.
- During the successful negative control, PCR 7 was extended in the emulator. PolicyPCR returned TPM_RC_VALUE. The test also rejected use of an empty password for signing. The TPM was discarded after each run.
- The standalone bundle command rejected empty inputs with exit code 1. See check-bundle-invalid.txt. No authentic combined Azure and NVIDIA record was available.

The final image ID was sha256:30b9083edd52697db58435f741da552408285bb4bcee0b08bd30e0c7379f8293. The privately retained Docker archive SHA-256 was d6ccbbdc57a5f237b8937e110ecd2e928cd00985c7e426b96a7f3f9db9d3b1ad. The digest is specific to the retained archive. Rebuilds can differ by platform tooling and Debian package resolution. The binary inventory is in binaries.sha256.
