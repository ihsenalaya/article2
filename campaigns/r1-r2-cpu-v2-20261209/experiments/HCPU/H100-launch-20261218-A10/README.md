# H0 A10 | Numerical agreement, qualification held at shutdown

On 18 December 2026, both protected engines returned the four expected answers on one confidential H100 NVL. An independent verifier accepted a new signed report after each output, while the corresponding process still held the GPU. The predefined full-sequence check rejected the vLLM run during revocation. **H0 remains incomplete.** No E10 workload or key delivery was attempted.

[Protocol and reproduction](../../../protocol/H100-launch-20261218-A10/README.md) · [Redacted observations](events.json) · [CPU timing fixture](order.json) · [A9 result](../H100-launch-20261218-A9/README.md)

## Coverage

| Pod | Host PID | Leaf | Signed T, live / total | Observed outcome |
|---|---:|---:|---:|---|
| GPU allowed | 6931 | 12876 | 7 / 7 | Open succeeded and matched the policy |
| GPU withheld | 8601 | 13509 | 6 / 6 | EPERM on /dev/nvidia0 with an attributed violation |
| Transformers 5.22.2 | 11567 | 14357 | 25 / 31 | 4 / 4 correct, output checkpoint 25, complete retirement |
| vLLM 0.34.0 | 16689 | 15300 | 46 / 51 | 4 / 4 correct, output checkpoint 46, retirement rejected |

The pinned image, PyTorch 2.14.0, CUDA 13.0, BF16 and Qwen2.5-7B-Instruct were used with RuntimeGuard in enforce mode. vLLM used the in-process client, FlashAttention 3 and the confidential-computing copy path. The identical tokenized inputs yielded A, B, C, A with token IDs 32, 33, 34, 32 in both engines. These four one-token sentinels do not establish accuracy on a larger corpus, sustained throughput or concurrency.

All 95 T signatures and validity checks passed in the private historical replay. 84 reports also have live receipts. Validity does not imply authorization and compliance. Both device controls and the Transformers run passed their complete checks. The four Pods had distinct UIDs and leaves, generation 2, one common GPU identity and two empty post-removal table reads each. The opened and closed agent, boot and table identities matched. No stream reported dropped events or unknown loss.

## Why the vLLM run did not close

The worker spool high-water mark was 45. T46 passed the external checkpoint about 4.00 s after checkpoint initiation. T1 through T49 report authorization and conformity. After the controller withdrew D, the worker recorded a clean leaf invalidation ending at 547611673791 ns on CLOCK_MONOTONIC. The first subsequent denied open occurred at 547900515622 ns, **288.841831 ms later**. PID 16689 attempted one temporary file, two tabulate paths and three reads of torch/_dynamo/utils.py. T50 and T51 are valid, revoked, nonconforming reports. Each records the same cumulative six denials. There were six observed denied opens, not twelve. No denial was observed before the output checkpoint.

The live controller intentionally rejected the full sequence. It did not issue the second CPU/vTPM quote for the vLLM output. No result file, acceptance rule or signature was rewritten. The numerical comparison is an independent replay of the preserved results. The live comparison file remains absent.

The device report was captured during the live process with matching CUDA UUID, PCI, host compute PID and assignment. Initial and periodic platform checks were completed. The separate post-shutdown NVIDIA appraisal verified both token signatures, the device digest, challenge and identity against the saved evidence. This retrospective appraisal is not a fresh joint platform check. It cannot replace the missing vLLM CPU quote or certify the Kubernetes scheduler. Transformers completed the additional joint verification. Public commitments are in the output_witness and hold objects. The raw reports, signed tokens and private identity inputs remain outside the repository.

## Shutdown mechanism and prospective correction

The A10 application waited for SIGTERM before Python finalization. The controller had already withdrawn the policy by then. In the pinned PyTorch source, the registered dump_compile_times callback calls compile_times and imports tabulate at interpreter exit. Under a synthetic denial the interpreter also tries to read source lines for the callback. These observations identify a credible mechanism for the paths. The original host traces contain no Python stacks, so they cannot assign each open to a particular callback. The origin of the temporary file remains unconfirmed.

The [prospective generator](../../../protocol/H100-launch-20261218-A10/prospective10.py) registers a final observer before engine imports. Later Python exit callbacks run first under the original policy. A staged result is preserved, and only the identical output can reach the existing live checkpoint. Observed callback failure prevents that marker. No permission is added and the full tail check is retained. A diagnostic quote can be attempted after a failed tail without clearing the exception. The candidate was tested only on CPU. The lifetime of the real CUDA context, native destructors, live postflight and final T stream still require a new hardware qualification.

## Resources

The single authorized VM was reserved at 08:54:25 UTC. The runtime was restored at 09:05:58 UTC, and Azure reported PowerState/deallocated at 09:07:43 UTC, confirmed again at 09:07:44 UTC. Elapsed time was 797.49 s. Estimated compute cost was USD 1.5462 at USD 6.98/h, below the USD 5.24 and 45-minute limits. This is a compute estimate, not a billing statement. The reservation is closed.
