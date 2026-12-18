# H0 A9 | Correct vLLM outputs on a confidential H100, incomplete authorization checkpoint

**The numerical compatibility check passed. The full H0 gate failed.** Qwen2.5-7B-Instruct BF16 completed all four one-token tasks with vLLM 0.34.0 under RuntimeGuard enforcement. Transformers and vLLM returned A, B, C, A on identical input token IDs. Both returned token IDs 32, 33, 34, 32. The CUDA sentinel and finite-value checks passed. The synchronous in-process client, FlashAttention 3, explicit confidential copies and the disabled FlashInfer sweep were observed. The controlled opens behaved as expected. None of the eight adverse model-path events from [A8](../H100-launch-20261218-A8/README.md) recurred in the collected A9 logs or counters.

The source baseline was [886bc70e9](https://github.com/ihsenalaya/article2/commit/886bc70e9f8d826cd0a84e21b71e3a6322a184d7) with the [A9 generator](../../../protocol/H100-launch-20261218-A9/assemble9.py) overlaid before allocation. The [sanitized record](events.json) includes the 75 frozen hashes, distinct per-Pod identities, permit and attestation commitments, input and output tokens, report summaries, sample commitments, cleanup and instance states. The publication commit also contains retrospective tools. The [local dependency experiment](local-observations.json) uses the image interpreter and selected functions with simulated GPU and IPC. It contributes no model answers.

| Trial | Leaf | Outcome | Verified live / archived | Valid on replay |
|---|---:|---|---:|---:|
| grant-69a162 | 12780 | Device access allowed, matched, return 0 | 7 / 7 | 7 |
| withhold-8c826b | 13413 | EPERM with an attributed denial and signed violation | 6 / 6 | 6 |
| transformers-f99c21bf | 14323 | Four correct, signed result checkpoint 24 | 24 / 27 | 27 |
| vllm-10d24b36 | 15372 | Four correct, no accepted post-result checkpoint | 41 / 44 | 43 |
| **Total** | | **Four distinct Pods** | **78 / 84** | **83 / 84** |

## Why the sequence exited with status 1

The original controller captured the vLLM result at 08:33:28 UTC. External and worker times are reported in their own clock domains. All numbers used for the strict time comparison below come from the worker. The collector sampled both the report API and the host spool after saving the answer.

| Worker observation on 18 December 2026 | Evidence |
|---|---|
| 08:33:27 | T42 was authorized and conforming. The API and spool high-water marks were both 42 |
| 08:33:29.398345687 | Worker UTC sample defining the strict boundary |
| T43 timestamped 08:33:29 | Authorized and conforming. Second-resolution issuance and heartbeat cannot establish an instant strictly later than the sample |
| 08:33:31.000 | The agent could no longer confirm the GPU leaf or TPM pin |
| 08:33:31.001 | Agent recorded successful invalidation of leaf 15372 |
| 08:33:31, second resolution | The container terminated with exit code 0. T44 remained conforming with unknown authorization |

The available precision cannot order process exit and invalidation inside that second or isolate which part of the joint leaf and TPM check failed. A process disappearing before the collector finishes is consistent with the observations. No permission failure was logged for the model. The absence of a signed and authorized report strictly after the sample prevents acceptance. The independent replay confirms 84 signatures. The original verifier returned false on T44, specifically for `authorization-state-present`. Cryptographic integrity does not certify authorization.

The controller wrote no successful comparison record. The public replay recomputes the four-prompt numerical comparison from both output files while preserving the original controller failure and the missing vLLM boundary. The original A5 audit halted on T44. [review9.py](../../../protocol/H100-launch-20261218-A9/review9.py) preserves that same verifier command, all returned dispositions, failing check names and output hashes. Neither retrospective tool grants a live permission.

## Scope and closure

Only the designated confidential H100 ran. The controller restored the configuration at 08:33:52 UTC and verified the running binaries at 08:34:01. Each of the four cleanups had two consecutive empty readings. Boot, agent and table identity remained stable. The reservation lasted 706.44 s from 08:23:47 UTC to confirmed deallocation at 08:35:33 UTC. An independent instance view confirmed deallocation at 08:35:35. Estimated compute was USD 1.3697 at USD 6.98/h, within USD 5.24 and 45 minutes. This estimate excludes persistent storage and is not an invoice.

The four paired outputs establish narrow compatibility for the frozen inputs. They do not measure throughput, long decoding or concurrent serving. Hardware-to-Pod association remains conditional on the host observation. The commissioning verifier did not assert `hardware_verified` or `may_release`. No E10 operation or key release was attempted. The prospective lifetime change in the [methods](../../../protocol/H100-launch-20261218-A9/README.md) has only local test evidence.
