# H0 A7 | Paired device controls and a stopped engine sequence

**H0 incomplete.** The controller ran three distinct Pods on one confidential H100. Both device controls passed. Transformers produced all four expected labels and token IDs. Its final report gate failed. vLLM was never started. No numerical claim about vLLM can be made from A7.

| Arm | Observed outcome | Signed T checked at run time / total | Disposition |
|---|---|---:|---|
| Permission present | Targeted device open succeeded. The LSM event matched the caller. | 4 / 4 | Pass |
| Permission withheld | Opening `/dev/nvidia0` returned EPERM with an attributed denial. The valid signed T recorded a violation. | 5 / 5 | Pass, expected negative |
| Qwen2.5-7B-Instruct BF16 with Transformers | A, B, C, A with token IDs 32, 33, 34, 32. The CUDA sentinel and finite checks passed. | 20 / 25 | Numerical result retained. Controller exit 1 |
| Qwen2.5-7B-Instruct BF16 with vLLM | No Pod or response | — | Not attempted |

## Why the controller stopped

The collector recorded the result at 07:28:15 UTC. The final captured policy still showed the same UID and generation, an active decision and a verified state. The signed history contains an authorized prefix of 23 reports and a revoked suffix of two. Both terminal reports remained conforming. The issuance timestamps of T24 and T25 were 07:28:21 and 07:28:23 UTC on the host. A7 did not record a fresh live report boundary between result capture and decision deletion. Those timestamps alone cannot locate the exact revocation relative to deletion.

The A6 rule used by A7 permits revocation only on the last report. It rejected T24 as an in-run loss of authorization. This is a gate failure. The evidence does not establish an inference violation. No report was removed and the original disposition is unchanged. The private signature replay checked 34 of 34 reports, including five available only retrospectively. All three Pod cleanups had two consecutive empty readings. See the [sanitized records](events.json) and [reproduction procedure](../../../protocol/H100-launch-20261218-A7/README.md).

## Release and provenance

The controller restored K3s at 07:28:42 UTC. It checked the agent, manager and empty tables again at 07:28:53. The owner initiated release at 07:28:56 and confirmed deallocation at 07:30:25. The optional second Linux CLI read failed to obtain an access token after release. An independent Windows Azure CLI instance view confirmed `PowerState/deallocated` at 07:30:55. A WSL socket timeout was also retained in the private log. The running single-entry sequence reached its programmed stop without requiring another WSL launch.

Elapsed reservation time was 604.98 seconds. Estimated compute was USD 1.173 at USD 6.98/h against a USD 5.24 ceiling, excluding persistent storage. The frozen A7 controller subset was built from commit `63e50c16dd302e7def5514d36aef0cd867fcf9bc` with the A7 path changes and private lease adapter. The SHA-256 commitments identify the files used. This publication postdates the observations. No E10 key was released.
