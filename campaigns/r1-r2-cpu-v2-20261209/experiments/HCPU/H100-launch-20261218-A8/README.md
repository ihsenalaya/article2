# H0 A8 | Successful device controls and a vLLM policy violation

**H0 remains incomplete.** Qwen2.5-7B-Instruct loaded on the confidential H100 under RuntimeGuard enforcement. Transformers produced all four expected one-token answers. The collector stopped vLLM after the first live violation. There was no vLLM response to compare. The vLLM accuracy denominator is zero. No E10 request was made.

The [protocol and reproduction commands](../../../protocol/H100-launch-20261218-A8/README.md) describe the method. The [sanitized record](events.json) retains the four distinct Pods and 89 verified reports. The source baseline was [6e9d4c61](https://github.com/ihsenalaya/article2/commit/6e9d4c613e651fec0d09f8cc6c9349ade02aaab3) with the A8 launch variant overlaid before allocation. The `frozen` inventory commits to the actual 75 inputs. The later publication SHA identifies the evidence and retrospective analysis.

| Pod | Observed outcome | T verified live / total | Disposition |
|---|---|---:|---|
| grant-2aba2a | Device open matched an allow event and returned 0 | 6 / 6 | Pass |
| withhold-1f79a5 | Same GPU, new Pod. The targeted open returned EPERM with an attributed denial and signed violation | 7 / 7 | Expected negative control passed |
| transformers-2809be86 | A, B, C, A. Token IDs 32, 33, 34, 32. CUDA sentinel and finite checks passed | 24 / 27 | Checkpoint 24 exceeded the sampled high-water mark of 22. All 27 were conforming and authorized |
| vllm-2417ad06 | Model loaded, confidential copies enabled, FlashAttention 3 selected, FlashInfer autotune skipped, graph capture completed | 43 / 49 | Controller exit 1. No accepted response or checkpoint |

## Observed order

The first 42 reports from vLLM were conforming. The 43rd was validly signed, authorized and in violation. Revocation first appeared at sequence 47. This differs from [A7](../H100-launch-20261218-A7/README.md), where the collector rejected an otherwise conforming reference history after multiple terminal revocations.

| First T with the cumulative change | Worker evidence | Interpretation |
|---|---|---|
| 43 | One denied execution. First matching event on leaf 15417 was PID 23221, `/usr/local/cuda/bin/nvcc` | First live stop condition |
| 44 | One denied file open. PID 19924, `/etc/inputrc` | Available retrospectively |
| 46 | Two denied executions in total. PID 23672, `/usr/sbin/ip` | Available retrospectively |
| 47 | Authorization revoked | The violation predates revocation |
| 48–49 | Six denied file opens in total. The five additional events concern tabulate and Torch Dynamo files under `/usr/local/lib` | First counted in a revoked report. These do not justify adding runtime permissions |

The early agent snapshot contained two denied operations. The closing snapshot contained all eight. The report counters match the kind totals. Paths and process IDs come from agent records, not signed syscall arguments. The join uses a unique workload leaf, event order and cumulative increments. It cannot establish the exact caller library, process arguments, or return code for the model's internal requests. Reported loss was zero. This does not independently prove kernel monitor fidelity. There was no recorded CUDA assertion, incorrect vLLM answer or GPU-device denial in the model reports.

## Offline investigation after shutdown

A6 deliberately removed nvcc from the executable allowlist. Disabling the FlashInfer sweep removed one source of compilation requests. A separate [DeepGEMM capability check](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/utils/deep_gemm.py) can attempt to read the compiler version while the [warm-up condition](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/model_executor/warmup/kernel_warmup.py) is evaluated. The [source replay](probe-simulation.json) used pinned A5 dependencies from the same image. It simulated an eligible GPU, installed module and denied subprocess. Merely skipping the warm-up still invoked the version probe. Setting `VLLM_USE_DEEP_GEMM=0` suppressed it in both simulated branches. This establishes a plausible path, not the arguments of the observed execution.

A local GNU Readline import on Python 3.10.12 opened `/etc/inputrc` by default and `/dev/null` with `INPUTRC=/dev/null`. A separate local Python 3.12.16 used libedit and did not reproduce that access. The actual dependency remains to be attributed in the container. [CPython's UUID fallback](https://github.com/python/cpython/blob/3.12/Lib/uuid.py) can invoke ip and [vLLM uses uuid1](https://github.com/vllm-project/vllm/blob/v0.34.0/vllm/v1/engine/core_client.py). The logs do not establish this path. Capture parent and argument metadata restricted to these executables in a controlled diagnostic before deciding on any permission change.

The candidate changes two environment variables for an offline template only. Seven stale or altered configurations were rejected for each of the sample, archived Transformers and archived vLLM templates. No device, file, executable or network grant was added. A new measurement would require a separately identified build, fresh signed identities, repeated device controls and a fresh reference. The candidate has no GPU validation.

## Resource closure and evidence limits

A8 reserved at 07:51:21 UTC on 18 December 2026. Runtime configuration was restored at 08:03:10. All four cleanups returned two empty map readings. The boot, agent and map identifiers matched at open and close. The watcher recorded deallocation at 08:04:51 and the instance view confirmed it at 08:04:53. The interval was 809.88 s, estimated compute USD 1.5703 at USD 6.98/h against USD 5.24 and 45 minutes. This estimate excludes persistent storage and is not an invoice.

The private verifier replayed all 89 report signatures, including nine available only retrospectively. The external consistency checks do not certify the full hardware-to-key-release binding. Both `hardware_verified` and `may_release` remained false. A8 cannot qualify E10.
