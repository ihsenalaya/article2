# H100-R7-20261217 | Reproduction

[Findings and limitations](../../review/HCPU/H100-R7-20261217/README.md) · [Host observations](../../experiments/HCPU/H100-R7-20261217/) · [K3s template review](k3s-r7/README.md)

From a full Git checkout with the R4 ancestor available and unmodified file bytes, run the following command at the repository root.

    bash campaigns/r1-r2-cpu-v2-20261209/protocol/H100-R7-20261217/run_offline.sh

The Linux amd64 suite uses Python 3.12 with cryptography 48.0.1, Go 1.25.0, writable temporary storage and /dev/shm. Pre-cache github.com/cilium/ebpf v0.22.0, golang.org/x/sys v0.43.0 and google.golang.org/protobuf v1.31.0 using the module files in lsm and assignment-r7. Also populate the module cache for HCPU-Trust-20261217/platform and the operator and agent modules from their pinned Go module files before offline execution. The test runner disables the module proxy and uses no VM, GPU, attestation endpoint, credentials or administrator privileges. The narrower public record check requires only Git and Python 3.10+.

    python3 -B campaigns/r1-r2-cpu-v2-20261209/protocol/H100-R7-20261217/replay.py

The checker validates historical manifests in their own coordinate systems. R5 changed ebpf-agent/internal/policy/gpu.go. For the R4 manifest, Git supplies that single file from be42cac4a3f6973d46a682cb88497350d7465c9c. The R7 manifest covers the current file independently. The readiness check leaves private fields blank and requires the additional missing-boot observation. The synthetic pilot reconstructs the frozen input tree by digest in scratch. The launcher and staging unit tests run in separate interpreters because both import a module named stage and the launcher enforces its file path.

## Scope of replay

The two probe harnesses select the original file_open hook and four maps from the repository object. Offline checks parse the object without attaching. The K3s template and assignment tests use recorded configuration and synthetic identities. The installed native plugin and offline proposal are distinct. The Ubuntu command records ending in .sh.txt and the K3s installer document the host changes. They are machine-specific and excluded from replay. The first apt attempt failed. Only install-local.sh.txt describes the successful kernel installation. Never run these records as a deployment pipeline.

Private verification requires the authorized custodian's original, unmodified evidence and trust inputs in a protected scratch tree. The public JSON files are summaries and cannot substitute for signatures. In private_replay, verify1019.py takes a directory containing k1019/, k1019-maa-certs.json and an independently pinned expected-vmid. verify_direct.py uses k1019/ and ref-nvidia with OpenSSL 3. Both emit projections on stdout. The GPU capture excerpt has a challenge placeholder. nvatreplay.py and nvat_negative.py require a separate fresh scratch tree with NVAT 2.1.0 at nvat/local, the protected evidence and network access to OCSP and RIM services. Results can change over time. Do not copy raw output into a public checkout. nvat_summary.py accepts the captured request array, the saved verifier JSON and the mutation results in that order. The original signed inputs, identities, access information, private keys, model contents and external resource controls are excluded.

## Paired observations, local cache and NRAS

The r8-assignment subdirectory contains the additional observation checks from the extension of R7. In private_replay, the two collection excerpts document the first and paired procedures. Neither procedure starts a model. pod_summary.py reads the two earlier records and distinguishes matching endpoints from uninterrupted execution. The paired verifier consumes the additional end records independently.

cache_host.sh records the host-side cache job. The private transport supplied an absolute deadline, a fresh attempt name and the pinned tools at the PINNED_TOOLS marker. pack_host.sh records the second, local-only software scan on this host. cache_bundle.py takes the reconstructed pilot directory, private model directory, the verified K3s content store and a new output directory. It selects a filesystem reader for the original OCI scanner. Integrity checks on every input still apply. The image was pulled, unpacked and re-read. Its entry point has not been executed. Revalidate availability and all digests after reboot.

The nras scripts are separate from public regression tests. Use only a protected custodian environment, authenticated vendor binaries, a protected inherited service credential and the [official NVIDIA service](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/sdk-cli/command-reference.html). The optional request.py accepts the NVAT executable, library directory, private captured evidence array, matching SPDM summary and an unused absolute private directory. It submits a single recorded GPU report to NVIDIA. Never publish its output directory. The first collection obtained the issuer JWKS after the response. The second obtained it before sending the request. Private records can be rechecked without another service call.

    python3 -B nras/project.py "$PRIVATE_RUN" "$LOCAL_NVAT_RESULT" "$RECORDED_ARRAY" "$SPDM_SUMMARY"
    cd ../HCPU-Trust-20261217/platform
    go run ./cmd/replay-nras "$PRIVATE_RUN/fixture.json"

Use a fresh protected copy for project.py. The replay compares two model labels explicitly and checks the signed UEID and versions against independently obtained local verification records. This is diagnostic corroboration only. For a live request, use externally enrolled pins, verifier-generated challenges, a fresh capture and real observation time. replay-nras has no grant or model-admission operation. The original cmd/check-bundle still uses the verifier's own current time. To reproduce the prior rejection, build the same replay command in a disposable copy using gpu.go from 989c394f70444652405c5d8ed55891ec021687d1. Verify the corrected version in a separate clean checkout.
