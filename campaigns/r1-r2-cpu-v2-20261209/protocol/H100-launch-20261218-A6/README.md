# H0 A6 | Confidential vLLM warm-up and preflight

**Status: incomplete.** The session ended before any workload or device-control Pod was submitted. No inference, per-leaf permission result or E10 qualification can be inferred from this run. The adjacent [evidence table](../../experiments/HCPU/H100-launch-20261218-A6/README.md) separates the physical observations, private replays and local simulations.

## Testable change

The last archived A5 attempt had selected FlashAttention 3 before a separate FlashInfer autotuning sweep attempted to build a global timer kernel. RuntimeGuard rejected the shell path. The unit of intervention is the vLLM Python engine configuration. The A6 recipe passes `enable_flashinfer_autotune=False` to `LLM`. It keeps Qwen2.5-7B-Instruct, BF16, TP=1, fixed token IDs, the vLLM 0.34.0 image, CUDA 13.0 and confidential host-to-device copies. See the [vLLM engine configuration](https://docs.vllm.ai/en/latest/configuration/engine_args/) for the public option. The private source hashes in the [control-flow record](../../experiments/HCPU/H100-launch-20261218-A6/source-check.json) identify the exact implementation tested.

The isolated source replay inspects keyword forwarding and evaluates the pinned configuration, sweep and attention branches with a simulated SM90 interface and a FLASH_ATTN group. It enters the sweep once with the default, once with True and zero times with False. The attention branch remains present. Other runtime paths might still invoke the FlashInfer timer. Any reported timer fallback, missing skip or CC-copy marker, startup exception, nonconforming T or numerical mismatch blocks acceptance. This profile changes warm-up optimization. It cannot provide a paired performance comparison with the default profile.

The A6 generator removes six executable entries from the final A5 host-specific allowlist, including ninja and nvcc. The observed selection has 26 entries. Shell execution stays denied. Torch and Triton still have explicitly named compilation tools. The signed Pod specification carries the profile and stack digest. The controller checks the requested, created and held Pod, the OCI environment, the host files, and the mounted stack before release and during sampling. The external receipt carries the same pins. Each result requires the four input and output token sequences, finite checks, the CUDA sentinel and matching packages. The post-run verifier revisits prepared and published records against the archived policy and TPM public point at signature time. Historical verification is recorded separately from live authorization. A final revoked, conforming report can follow shutdown. No earlier revocation or violation qualifies.

## Reproduce from the repository root

Use Python 3.10 or later. No cloud endpoint is used by these commands.

```sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol
a="$p/H100-launch-20261218-A6"
python3 -IB "$p/H100-launch-20261218-A5/replay.py"
python3 -IB "$a/test_a6.py"
python3 -IB "$a/test_integrated.py"
python3 -IB "$a/replay.py"
```

`assemble.py NEW_DIRECTORY` reconstructs the staged A6 scripts. It requires the A5 hash inventory, the R3–R5 protocol inputs and the corrected image inventory in this directory. The private owner, enrollment credentials and cloud access remain outside the repository. The public replay checks the escrowed file commitments for consistency with staged code where available. To rerun the source branch test, use `python3 -IB "$a/replay_sources.py" PRIVATE_A5_ARCHIVE`. To regenerate the sanitized A6 ledger, use `python3 -IB "$a/export_private.py" PRIVATE_A6_LEDGER PRIVATE_A6_CONTROLLER`. Preserve the source archive, private logs and raw certificates in controlled storage.

## Recovery introduced after A6

The original controller used another Windows-to-WSL connection to start the verification steps. New connections repeatedly failed with code 0x8007274c. The owner logged a socket accept timeout. This identifies the failed interface. The underlying WSL service fault remains undiagnosed.

`integrated.py` and `linux_sequence.py` run from a single Linux parent. They preflight the imports, pinned stack, binaries, assets, shell syntax and independent signer before acquisition. A separate local owner checks the cloud shutdown schedule before requesting power. The parent starts the protected actions directly as Linux subprocesses. There is no second WSL launch in that path. The independent shutdown remains mandatory. Every stage is reserved before execution. An existing lease or recorded attempt prevents re-entry. A failure propagates through restoration, the closing inventory and targeted release. A dead parent still leaves the separate inactivity watchdog and cloud stop. The private adapter confirms the instance view.

For Kubernetes patching, re-read each workload immediately before applying the JSON patch. Require the previous namespace, name, UID, generation, API, kind and complete spec with no deletion in progress. Refresh the resourceVersion precondition while preserving the original UID guard. Any further conflict stops the operation. This stricter helper is a post-session change. The manual A6 recovery checked UID and spec and re-read both configuration maps.

The local process tests exercise normal completion, denial of re-entry, failure ordering, real exit 75, restoration, confirmation failure and object drift. Private Linux preflight loaded the real controller and verifier, used a disposable local OpenBao signer and checked the 13 archived A5 reference signatures. The integrated path has yet to run on a newly authorized GPU session. H0 still requires fresh hardware evidence, paired device controls, both protected engines, complete signed histories and verified cleanup. No E10 key release is enabled.
