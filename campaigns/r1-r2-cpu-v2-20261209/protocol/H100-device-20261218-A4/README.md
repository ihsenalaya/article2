# H100 · A4 device control on K3s

The original A4 software package at ee6837b9027343832b3148c9912f14009aa3cbea is the source for this separate physical run. Its offline results are unchanged. The controller variants below concern export timing after the observation. They use the same permission contrast, kernel object, probe, agent, verifier and freshness bounds. The device probe runs inside the pinned image instead of the model server. It never loads weights, performs CUDA inference or requests a data key.

The operator and agent were updated before testing on the dedicated single node. The same agent process, kernel boot, GPU and four map IDs were required throughout the controls. The private adapter verified ownership, checked an independent shutdown schedule and opened a pinned SSH tunnel. The local OpenBao service signed D. The external verifier checked the derivation of P, hardware evidence and the signed assignment. Each fresh process requested one read-only open of /dev/nvidia0. A matched LSM event and return code were required inside the syscall window. The protocol checks the positive and negative outcomes on a device with the same major and minor, using different Pods and assignments. All observations after removal are checked separately from permission at the syscall.

The initial collector waited for empty tables before draining the final reports. The first revision in early.py reads the API tip at removal, drains through that tip and checks it again after two empty reads. The second revision in batch.py additionally exports the independent closing snapshots through one SSH call with five local readers, after the post-effect T check. It requires the complete inventory and verifies map cleanup even if receipt verification fails. It makes no change to the signed status, active permission interval or data-plane policy. This is commissioning, with successive diagnostic procedures. Do not pool the attempts into a single experimental estimate.

## Reproduce

From a clean checkout with Python 3.12 run

    c=campaigns/r1-r2-cpu-v2-20261209
    p="$c/protocol/H100-device-20261218-A4"
    e="$c/experiments/HCPU/H100-device-20261218-A4"
    (cd "$p" && sha256sum --quiet -c SHA256SUMS)
    (cd "$e" && sha256sum --quiet -c SHA256SUMS)
    python3 -IB "$p/replay.py" "$e"

This reconstructs both controller variants and checks their hashes against the run log. It checks the public projection for identity, effect, report continuity, recorded verdicts, map retirement, timing and accounting. Public hashes cannot independently authenticate the private observations.

The private projection command is `python3 -IB "$p/project.py" "$LEDGER" "$VERIFIER" "$OCI_ARCHIVE"`. Compare its output byte for byte with projection.json. The script reuses the A3 device attribution checks, verifies the TPM public-area hash against the saved assignment and replays signatures at issuance. It keeps missing live verification distinct from historical replay and never reissues approval. The credential adapter, original signatures, raw hardware reports, private keys, SSH information and archives remain private. The rollout and closure scripts are provenance artifacts requiring a separately approved live environment. The offline commands invoke neither.

The next gate is a distinct, authorized H0 session. Before allocation the live input to the model-start authority, the actual in-image entry points, the node-side control mount, the model-specific allowlist, and the frozen input and output checks must be ready. Only a fresh protected launch and inference comparison can qualify the model path.
