# H0 A8 | Confidential H100 inference with a signed post-result checkpoint

## Prespecified scope

One H100, K3s, the NVIDIA runtime, RuntimeGuard in enforce mode and four fresh Pods. The ordered stages are an allowed device open, a withheld device open, Transformers as a numerical reference and mandatory vLLM 0.34.0. The comparison uses the [A6 configuration](../H100-launch-20261218-A6/README.md), Qwen2.5-7B-Instruct BF16, tensor parallelism of one and four frozen one-token greedy classification controls. The local signer, verifier, independent stop and restoration sequence use the [A7 design](../H100-launch-20261218-A7/README.md). Every reservation and device assignment is fresh. No E10 key request is in scope.

The scheduled Azure stop must precede the 45-minute cap by at least 15 minutes. A local watchdog stops earlier. Each stage has a further time check. Any unresolved stage blocks subsequent model starts. Restoration, table inspection and targeted deallocation are independent of numerical success. No retry or alternate engine is part of this invocation.

## Observation boundary

The [A7 record](../../experiments/HCPU/H100-launch-20261218-A7/README.md) lacked a post-result receipt. Its original disposition is preserved. Counting revoked reports at the tail makes the outcome depend on publication cadence and teardown latency.

1. Store the engine response. Check CUDA, model inputs, token IDs, finite values and package versions. Require vLLM diagnostics for FlashAttention 3, explicit confidential-computing copies and disabled FlashInfer autotuning. Preserve the refusal of JIT timer errors and timing fallbacks.
2. Before requesting retirement, read the current API report and sample the worker's prepared and published sequence numbers, boot ID and UTC time. Retain the greater sequence number. Keep the workload unchanged.
3. Require a later report from the same Pod and epoch. Its signed issuance and heartbeat must both be strictly later than the worker sample even when truncated to seconds. Both comparisons use the same host. Verify the signed sequence externally while the permit and evidence are fresh. The controller measures its own remaining duration with a monotonic clock and also checks the absolute deadline.
4. Save the hashes of the response and fresh report together with the sequence, policy, decision, identity binding and controller times. Require a valid, authorized and compliant live receipt for **every** report through this checkpoint.
5. Collect the tail, check two consecutive empty map readings and reconcile the settled API tip with all prepared and published records. Require a contiguous, valid and conforming history with the same identity and no reported loss. After the checkpoint, an authorized prefix may be followed by a revoked suffix of any length. No return to authorized is accepted. A revoked report before or at the checkpoint fails the run. The checkpoint establishes order relative to the response. It cannot attribute a later revocation to a specific cause.

## Reproduction

Run from the repository root with Python 3.10 or later. These public commands perform local checks only.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol"
a="$p/H100-launch-20261218-A8"
python3 -IB "$a/test_boundary.py"
python3 -IB "$a/replay8.py"
```

The public replay rebuilds the launch sources, checks their hashes and verifies the redacted report histories, observations, budget and stage ordering. Controller monotonic times and worker UTC values belong to separate domains. Missing private inputs cannot be recovered from the public digests.

For a custodian with the original private ledger, matching verifier binary and pinned reports module on PYTHONPATH, write the outputs below to a private scratch directory.

```sh
python3 -B "$p/H100-launch-20261218-A5/verify_private.py" "$ledger" "$verifier" > "$scratch/review.json"
cmp "$scratch/review.json" "$ledger/review.json"
python3 -IB "$a/export_private.py" "$ledger" > "$scratch/events.json"
cmp "$scratch/events.json" "$c/experiments/HCPU/H100-launch-20261218-A8/events.json"
```

The private signature replay evaluates historical evidence at issuance time and checks live receipts separately. The commissioning verifier reports signature consistency and observed identity agreement. A positive numerical result would cover the four specified prompts. It would leave independent hardware binding, release of encryption keys, concurrent inference, longer decoding and E10 outside the claim.

## Post-run diagnostics

The following commands are outside the measured session. The first exercises a synthetic input without creating a Pod. The second requires Linux, strace and a system Python linked against GNU Readline.

```sh
python3 -IB "$a/candidate.py"
bash "$a/readline-probe.sh"
```

With the private source archive and original manifests, the following commands reproduce the pinned simulation and template checks.

```sh
python3 -IB "$a/probe_check.py" "$a5_ledger/compiler-source.out" > "$scratch/probe.json"
cmp "$scratch/probe.json" "$c/experiments/HCPU/H100-launch-20261218-A8/probe-simulation.json"
python3 -IB "$a/candidate.py" "$ledger/vllm-2417ad06/manifest"
python3 -IB "$a/candidate.py" "$ledger/transformers-2809be86/manifest"
```

The early per-Pod log and closing agent log are deduplicated by event identity. The public replay checks the signed counter summaries against the observed ordering and counts. Its checks of the held sequence are regression assertions for A8 alone. The prospective acceptance rules remain independent of these particular observations.
