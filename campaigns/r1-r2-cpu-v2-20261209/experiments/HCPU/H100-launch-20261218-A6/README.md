# H0 A6 | Observations and limits

**Disposition: incomplete.** One H100 session, zero device-test Pods, zero model Pods, zero of four new Transformers answers and zero of four vLLM answers. No access denial was inferred from the absence of an attempt. No additional VM was requested by this controller.

| Observation | Evidence | Interpretation |
|---|---|---|
| 06:49:21 UTC reservation, 06:51:23 running, 06:51:52 SSH | [Lifecycle](events.json) | Existing dedicated H100 NVL. No E10 execution. |
| First Kubernetes workload update rejected | Redacted private file commitments and configuration refresh in [events](events.json) | Both configuration maps had applied. Both workloads retained UID and spec while their resource versions advanced. Re-reading the resource versions allowed the guarded update. |
| Linux 7.0.0-1019-azure-fde, NVIDIA 595.91.07, CC on, Secure Boot, vTPM device | [Platform and image](events.json) | Read-only checks. No fresh composite attestation or GPU assignment to a model process is claimed. |
| Agent and manager binary hashes matched, zero restarts, enforce startup log, three live LSM programs | [Inventory](events.json) and [host checks](../../protocol/H100-launch-20261218-A6/host-proof.sh) | The four maps were empty before admission. This is a prerequisite for testing a specific leaf. |
| All 40 image layers and the local model passed verification | [Pinned image](../../protocol/H100-launch-20261218-A6/stack.json) and [cache](events.json) | Preflight only. No package or model replacement. |
| Windows-to-WSL launches failed, socket accept timeout recorded | [Local failure](events.json) | The original SSH tunnel remained open. Host inventory continued over a separate pinned SSH connection. No unsigned dispatch was attempted. The OCI switch was never entered. |
| Closing at 06:59:34 UTC, deallocated at 07:01:27, independent instance view at 07:01:32 | [Release](events.json) | 726.47 seconds from reservation to confirmed release. Estimated compute USD 1.4085 at USD 6.98/h. This is a duration-based estimate, excluding persistent storage. |

The original rejected activation and the subsequent successful refresh are distinct evidence files. The deployed agent and manager kept the A6 session configuration. No model-specific containerd override was installed. A later owner must rotate the session and verify the prior identities before use. The public [protocol and tests](../../protocol/H100-launch-20261218-A6/README.md) describe the subsequent preparation. The [archived source replay](source-check.json) exercises Python branches with substitutes. It does not report a CUDA execution. The measured inputs derive from base commit `580163da67a27c8abceabc46e4314f7da2a665d5` plus the staged files identified by hash. Publication is a separate commit.
