# H0 A10 | Protected single-GPU inference and the output checkpoint

## Question

Can the same synchronous [A9](../H100-launch-20261218-A9/README.md) workload stay protected until a report produced strictly after its output has been verified externally? Can the external observer corroborate which device was active in that process? The [A9 hold](../../experiments/HCPU/H100-launch-20261218-A9/README.md) is immutable. No prompt or trial is pooled across sessions.

## Fixed controls

A10 uses the same enforced, default-deny RuntimeGuard profile, cooperative NVIDIA OCI start barrier, model and tokenizer, BF16, single-GPU and single-sequence settings, frozen greedy one-token prompts, reference Transformers run and mandatory vLLM 0.34.0 synchronous client. The build reuses the A9 image digest and overrides. The model, rights, signed decision format, report schema and verifier checks are unchanged. The additional observations change the signed stack digest. This is a new qualification, not a latency comparison.

Each fresh control Pod must see the GPU. Its device open must succeed with the right present and return EPERM with an attributed denial on the same path without the right. A denied control must produce a valid report of the violation. Model launch requires a verified assignment, D, derived P, a protected leaf, read-back of the active maps and a fresh positive T. Both engines must pass the CUDA sentinel and finiteness tests and produce the fixed token IDs and labels. vLLM must show CC host-to-device copies, the in-process client and the specified backend. No key delivery, HTTP throughput, multi-GPU inference or E10 workload is evaluated.

## Output and lifecycle

* The model process obtains PCI address and full GPU UUID from the current CUDA driver context after synchronizing, with exactly one visible device. It records that observation and the output hash in an exclusively created per-Pod file. The frozen process emits its result and a hash marker once. It then waits for normal termination for at most 30 seconds, without generating further tokens. A timeout is a failure.
* The controller checks the result, refreshes the same unexpired permit under the existing hard limits and checks the live process, Pod, assignment, policy, reports and maps. It reads through the original host PID's root with a bounded non-following file open. The host checks the same PID on the sole NVML handle, its PCI address and UUID, and obtains fresh GPU evidence from that handle. The challenge incorporates a random salt, the original session nonce and the observation containing the exact output digest. The certificate chain must match the initial capture.
* A fresh T must exceed both API and spool high-water marks after output. Both worker timestamps, conservatively rounded down to seconds, must exceed the worker sample. External verification must finish before expiry. The Pod must still be running with the same container and zero restarts. Withdrawal then precedes deletion. The complete sequence is checked again. A revoked suffix is permitted only after the cut. Unknown authorization, loss, gaps, reactivation or mismatched signatures fail qualification.
* After cleanup the external controller submits the previously captured GPU report for authenticated NVIDIA verification and requests a second CPU/vTPM quote with the same result challenge. These checks occur after the live measurement. The initial CPU and GPU checks gate launch. No new permit is issued by the output verifier. Hardware attestation, a Kubernetes mapping and a signed report are distinct evidence sources.

## Scope of the binding

The manufacturer evidence identifies the device by UEID. PCI, CUDA UUID, process membership, kubelet allocation and cgroup observations depend on the trusted host and application instrumentation. A vendor signature over a nonce does not certify Kubernetes scheduling, the individual computation or the output semantics. The scoped witness strengthens the consistency test on this single full GPU. Neither the legacy bundle verifier nor a public replay authorizes a key release. E10 needs separate approval and a complete key-release trust argument.

## Reproduction from repository root

Use Python 3.12 and the campaign's pinned dependencies. The process-signal check needs Linux.

```sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol
python3 -IB "$p/H100-launch-20261218-A8/test_boundary.py"
python3 -IB "$p/H100-launch-20261218-A9/test_launch.py"
python3 -IB "$p/H100-launch-20261218-A9/test_prospective.py"
python3 -IB "$p/H100-launch-20261218-A10/test_binding10.py"
python3 -IB "$p/H100-launch-20261218-A10/replay10.py"
```

The public replay regenerates the signed workload inputs and checks the exported commitments, ordering, counts, control outcomes and disposition. It does not authenticate redacted device certificates or reverify private signatures. On the private controller, use A9 review9.py with the original ledger and pinned verify-evidence binary, compare with the stored review, then use A10 export_private.py on the ledger and compare the bytes with events.json. The historical signature check uses the issue time of each T. It cannot retroactively establish freshness. The controller's separate live receipts are preserved.

[Observed outcomes](../../experiments/HCPU/H100-launch-20261218-A10/README.md)

## Additional failure and lifecycle tests

```sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol
python3 -IB "$p/H100-launch-20261218-A10/test_export10.py"
work=$(mktemp -d)
python3 -IB "$p/H100-launch-20261218-A10/prospective10.py" "$work/candidate"
# Supply an A9 extraction previously produced by its reproduce_cpu.sh.
bash "$p/H100-launch-20261218-A10/replay_order.sh" "$A9_EXTRACTION" > "$work/order.json"
cmp "$work/order.json" campaigns/r1-r2-cpu-v2-20261209/experiments/HCPU/H100-launch-20261218-A10/order.json
```

The optional Linux fixture reuses the A9 image extraction in an isolated user, network and mount namespace. It checks the source hashes and executes the original tabulate, compile_times and dump_compile_times functions from PyTorch using synthetic metrics. A temporary file callback is an independent example. The last column of each OPEN observation is 1 while the simulated grant is active and 0 after withdrawal. The original order showed nine late accesses in this fixture, including six source reads. Hardware showed six denials in total, including three source reads. Only the mechanism is reproduced. The candidate showed zero late accesses among the monitored paths. A callback fault suppressed the checkpoint. The Python audit hook models access denial without an eBPF program, real model, GPU or attestation.

The measured A10 controller and signed stack are reproduced by assemble10.py. The separately generated candidate is excluded from all measured outputs. If the postflight step was never reached, the private export requires the original saved retrospective NRAS record and never requests a replacement in replay.
