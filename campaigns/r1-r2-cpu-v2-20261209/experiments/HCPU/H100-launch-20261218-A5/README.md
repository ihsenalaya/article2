# H0-A5 | Hardware commissioning, 18 December 2026

**Incomplete.** Qwen2.5-7B-Instruct BF16 completed the four fixed one-token checks with Transformers. None of the six vLLM 0.34.0 starts yielded a numerical result. E10 did not run. The two device probes, eight Transformers Pods and six vLLM Pods were diagnostic starts under changing launch or policy configurations. They do not form repeated measurements of one intervention.

| Observation | Result | Interpretation |
|---|---:|---|
| Device allowed, then withheld | 2/2 matched | Same physical GPU hash, fresh Pods, return 0 then EPERM, signed negative report retained |
| Transformers fixed prompts | 4/4 | A, B, C, A with token IDs 32, 33, 34, 32. CUDA sentinel and finite scores passed |
| vLLM fixed prompts | 0/4 available | No comparison of output correctness or speed is possible |
| Pods with two clean map reads | 16/16 | Same boot, agent and four map IDs |
| Published signed reports | 210 | All signatures rechecked privately, 169 with saved live checks, 41 checked retrospectively only |
| Authorized and compliant reports | 160/210 | The remaining reports include violations and revocation. These are not signature failures |
| E10 units | 0 | No campaign key release |

The successful reference run produced 13 conforming reports. The first 12 were authorized. Report 13 recorded revocation on withdrawal. The unsigned policy preparation failure has no report and remains in the acquisition inventory. Complete histories and the distinct controller digests appear in [events.json](events.json). The public record uses hashed identifiers and raw-file commitments. Replay commands and verification limits are in the [protocol](../../../protocol/H100-launch-20261218-A5/README.md).

## Observed system

One Azure confidential H100 NVL. Secure Boot and CC mode were on. The host ran kernel 7.0.0-1019-azure-fde with BPF LSM and NVIDIA driver 595.91.07. K3s used the NVIDIA runtime, Toolkit 1.20.1 and RuntimeGuard in enforce mode. The agent digest was sha256:0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756. The Qwen revision was a09a35458c702b33eeacc393d103063234e8bc28. The vLLM image digest was sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484. Its 40 layers and all 12 model files were checked. The stack reported PyTorch 2.14.0, CUDA 13.0, Transformers 5.22.2 and FlashInfer 0.7.3.

## Failure sequence

| Profile | Engine | Evidence |
|---|---|---|
| 01–04 | Transformers | Toolkit helper execution and configuration access in the application leaf. One invalid pseudo-path was rejected by the signer. Profile 04 reached a denied helper re-exec |
| 05 | Transformers | After moving the barrier, runc could not open the process descriptor directory |
| 06–07 | Transformers | Dynamic linker lookup, compiler support and the NVIDIA application profile directory |
| 08 | Transformers | Protected startup and all four expected outputs |
| 08–10 | vLLM | GnuTLS configuration, the workspace and worker-local procfs reads |
| 11 | vLLM | The compiler alias /usr/local/cuda/bin/ptxas differed from its versioned path |
| 12 | vLLM | Runtime compilation requested nvcc and ninja |
| 13 | vLLM | C++ compiler, procfs and shell denials during FlashInfer initialization. The timing fallback was not accepted |

Later engine logs identified the explicit confidential host-to-device copy path. The model weights loaded and Torch compilation completed. Neither fact demonstrates correct generated tokens. No numerical result was substituted for a blocked run. Changes to tool paths, launch boundaries and deadlines preclude pooling. In particular, the good Transformers control and the last vLLM attempt used different signed policies. Any future paired claim requires fresh, compatible controls.

## Closure

Reservation began at 05:55:20 UTC. The K3s configuration was restored at 06:27:52 UTC. Executables, agent identity, active LSM links and empty tables were checked again at 06:28:01 UTC. The controller confirmed PowerState/deallocated at 06:29:36 UTC. A separate instance view confirmed it at 06:29:44 UTC. The conservative reservation duration was 2,056.53 s. At the session rate of USD 6.98 per hour, estimated compute was USD 3.9874 against USD 9. This is not a billing statement and does not include persistent storage. No other VM was managed by this session.
