# H0 A11 | Single-GPU qualification passed

On 18 December 2026 the protected Qwen2.5-7B-Instruct workload completed all four H0 controls in a single reservation on one confidential H100 NVL. No retry was used. Both engines produced the expected four answers. The externally verified reports remained conforming throughout both model runs and their retirement. This result is specific to the [A11 method](../../../protocol/H100-launch-20261218-A11/README.md). No E10 trial or key release was attempted.

[Per-Pod counts](counts.csv) · [Redacted ledger](events.json) · [NVIDIA receipt checks](nras.json) · [File digests](SHA256SUMS) · [A10 hold](../H100-launch-20261218-A10/README.md)

## Observations

| Control | Result | T checked live / archived | Last status |
|---|---|---:|---|
| Permission present | GPU open succeeded | 7 / 7 | Revoked, conforming |
| Permission withheld | EPERM attributed to the requested GPU path and PID | 7 / 7 | Revoked, violation |
| Transformers 5.22.2 | A, B, C, A | 27 / 31 | Revoked, conforming |
| vLLM 0.34.0 | A, B, C, A | 51 / 55 | Revoked, conforming |

The 100 archived reports had 100 valid signatures and 100 positive validity verdicts. There were 92 live receipts. The remaining eight reports were verified during retirement and historical replay. A valid signature may describe a violation or revocation. The negative control caused one matched denial on /dev/nvidia0. Five reports recorded the violation. They are not five independent attempts. Across both model Pods there were no denied events, reported losses or unknown-loss flags. Two empty post-removal table reads were present for every Pod, with matching initial and final agent, boot and table identities.

The same model and tokenizer revision `a09a35458c702b33eeacc393d103063234e8bc28` was verified before use. The single-sequence BF16 runs used PyTorch 2.14.0 and CUDA 13.0. Both yielded token IDs 32, 33, 34, 32 for the same tokenized inputs. Both CUDA and numerical checks passed. The vLLM logs confirm the in-process client, FlashAttention 3, the confidential host-to-device copy path and the frozen autotuning setting. These four greedy one-token checks do not estimate task accuracy, serving performance or concurrency.

## Evidence specific to the fix

| Engine | Last T at device observation | Post-output high-water mark | Fresh verified T | Further reports | Confirmed exit receipt |
|---|---:|---:|---:|---:|---|
| Transformers | 22 | 25 | 27 | 4 | Yes |
| vLLM | 45 | 50 | 51 | 4 | Yes |

For each model, the live CUDA identity matched the host PCI and GPU UUID, the NVML compute PID and the kubelet assignment. The signed report checkpoint preceded withdrawal and was followed by the same output digest in the retained termination stream. The vLLM worker produced 54 authorized conforming reports and one revoked conforming report. A10 had six denied file opens after policy withdrawal. None were observed under the A11 shutdown protocol. The new wrapper lets the model's Python callbacks run under the policy and ends the process explicitly on the expected termination signal. This is a controlled shutdown under a new wrapper. It does not show that unmodified interpreter shutdown would be safe.

The external controller completed the CPU/vTPM and NVIDIA verification of both result challenges. Ten distinct challenge records cover four initial checks, four renewals and two output checks. Offline re-verification of both NVIDIA tokens per record succeeded for 20 of 20 signatures against the archived issuer keys and receipt times. This replay is historical. The NVIDIA token identifies a UEID, while the trusted guest observes the scheduler, PID, UUID and PCI data. The manufacturer does not directly certify the Kubernetes assignment. The numerical comparator alone reports hardware_binding_verified=false, and the standalone bundle verifier retains may_release=false. The H0 disposition combines the separate evidence sources under the stated assumptions. It conveys no E10 release authority.

## Scope, accounting and reproducibility

The measured controller was generated against parent commit `4404fe117e9171025cb4479a3f345b3a3e85d1bb` with the A11 changes. The live frozen manifest SHA-256 is `8ed311bbe82cc57b363620ea8b4c33fd9af84814e757e29b5f9bc6731188a9bf`. The workload stack digest is `169c31000adc6585d4a858be39614f2ff863f90ab3760ac8cb9f9cf89008c7f0`. The publication commit includes the exact generator and the redacted outputs. See the [reproduction procedure](../../../protocol/H100-launch-20261218-A11/README.md#reproduce-the-checks) for the public and private checks.

Reservation started at 09:25:22 UTC. The controller restored the runtime at 09:36:11 UTC. Azure reported PowerState/deallocated at 09:37:50 UTC, reconfirmed at 09:37:52 UTC. Elapsed time was 747.5 s and estimated compute cost was USD 1.4493 at USD 6.98/h. The reservation is closed. No other VM was used for this run.
