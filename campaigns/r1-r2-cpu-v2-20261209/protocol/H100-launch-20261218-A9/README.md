# H0 A9 | Single-GPU synchronous vLLM under signed enforcement

## Scope and preconditions

This is a distinct compatibility profile for the synchronous Python `LLM` interface used by H0. The vLLM image, Qwen2.5-7B-Instruct revision and tokenizer, BF16, TP=1, single sequence, four frozen greedy one-token prompts, CUDA checks, enforced device rights and default-deny policies are inherited from [A8](../H100-launch-20261218-A8/README.md). CUDA graphs remain enabled. The engine is vLLM 0.34.0 and Transformers is a separate numerical control. There is no substitution, runtime fallback or in-session profile tuning. A9 does not evaluate an asynchronous HTTP service or compare its performance with A8.

The [previous workload](../../experiments/HCPU/H100-launch-20261218-A8/README.md) reported an execution denial before producing answers. Agent paths identified three operations before revocation. They did not identify the calling Python frames or arguments. We investigated three plausible paths in the exact pinned image. The changes below are combined in one fresh candidate for compatibility testing. They cannot establish a marginal effect on inference time.

| Observed path | Local branch under test | H0 setting |
|---|---|---|
| `/usr/local/cuda/bin/nvcc` | [DeepGEMM capability](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/utils/deep_gemm.py) invoked from [kernel warm-up](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/model_executor/warmup/kernel_warmup.py) | `VLLM_USE_DEEP_GEMM=0` disables the optional backend. FlashInfer autotuning remains off |
| `/etc/inputrc` | CPython import of GNU Readline | `INPUTRC=/dev/null` supplies an empty initialization file for noninteractive inference |
| `/usr/sbin/ip` | [Utility RPC](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/v1/engine/core_client.py) creates a UUID1. The image's CPython 3.12.3 lacks the native time-based UUID helper and invokes ip link | `VLLM_ENABLE_V1_MULTIPROCESSING=0` selects the direct synchronous InprocClient. A runtime assertion checks the selected client |

The multiprocessing option controls the client boundary. It leaves the model runner and confidential-computing copies enabled. A single dedicated process now hosts the client and the engine. A new process and fixed seed are required for each arm. The CPU replay does not execute CUDA. The live acceptance criteria still require FlashAttention 3, explicit confidential copies, the FlashInfer skip marker, the direct client marker, a finite numerical check and matching answers.

## Enforcement and measurements

The [generator](assemble9.py) changes the signed Pod environment and regenerates the preflight digest covering eight mounted inputs. The requested and held Pod, live OCI environment, mounted code, external receipt and pre-inference checks must agree. Changing an input invalidates the signed workload identity or its pinned stack. The probe pair and a new Transformers reference precede vLLM. The executable blocklist and complete policy generator are unchanged. No general permission to execute system utilities is introduced.

Every model response must precede a fresh valid, authorized and compliant report under the [A8 checkpoint rule](../H100-launch-20261218-A8/README.md). Preserve the complete sequence including any retirement suffix. Retain the union of the early and final log captures, with per-leaf attribution. Verify cleanup, restoration and targeted deallocation independently of numerical success. No release of data keys belongs to H0. The commissioning verifier checks signatures and consistency of the observed assignment under the host-trust assumption. Renewed attestation challenges are additional observations. They do not replace the original session binding of a signed report epoch.

## Public replay

Run the following from the repository root with Python 3.10 or later. These commands do not call Azure.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
a="$c/protocol/H100-launch-20261218-A9"
python3 -IB "$a/test_launch.py"
python3 -IB "$a/replay9.py"
```

For the independent Linux dependency experiment, use a fresh private scratch directory on an x86-64 machine with strace, user and network namespaces and a Python interpreter. The [script](reproduce_cpu.sh) streams about 10 GB from the public registry and checks the compressed digest of every layer. It keeps only a subset of files. It builds an isolated, read-only dependency tree and uses the image interpreter, GNU Readline, UUID implementation, ip and nvcc. The kernel, strace and namespace utilities belong to the local machine. The test extracts selected pinned Python functions, substitutes the GPU, executor and IPC transport, and makes each case in a fresh process. It cannot provide GPU qualification or attribute every access in the preceding run. No model or VM is needed.

```sh
probe="$(realpath "$a/reproduce_cpu.sh")"
scratch="$(mktemp -d)"
(cd "$scratch" && bash "$probe")
```

## Private evidence replay

The archive custodian can reproduce the signature and receipt checks with the frozen verifier and report module. Keep raw tokens, policy material, device identifiers, evidence, keys and transport traces private.

```sh
python3 -B "$a/review9.py" "$ledger" "$verifier" > "$scratch/checked.json"
cmp "$scratch/checked.json" "$ledger/review.json"
python3 -IB "$a/export_private.py" "$ledger" > "$scratch/events.json"
cmp "$scratch/events.json" "$c/experiments/HCPU/H100-launch-20261218-A9/events.json"
```

## Prospective lifetime test

The A9 engine runs in the main process. It returned and exited while the collector was looking for a strictly later signed report. The joint leaf or TPM check failed in the same reported second as container exit. The evidence cannot uniquely assign causation.

[prospective.py](prospective.py) builds a **different, offline-only** stack. It emits the complete result and a hash marker once, then keeps the same process alive without generating further tokens while awaiting the normal termination signal from Pod cleanup. A bounded timeout raises an error. The controller samples the same running Pod UID and container ID with zero restarts on both sides of the signed checkpoint, checks that the permit is still fresh and retains the original fail-closed authorization and tail checks. A signal is never evidence of compliance. An unexpected exit, signal, missing cut or terminal unknown state must not be used to pass the gate. The H0 comparison still ends at the original numerical output. The additional residence interval belongs to teardown.

Run `python3 -IB "$a/test_prospective.py"` on Linux. Tests cover generation, process lifetime, timeout, identity changes and the unchanged A9 rejection. Real kubelet termination, revocation ordering, the signal under GPU load and final reports have not been qualified for this candidate. This generator produces no reservation, signed deployment package or runnable VM session. Any such evaluation requires its own identity, allocation and fresh controls.
