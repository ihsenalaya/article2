# H100-R2-20261217 | Mandatory vLLM and kernel enforcement

**Local preparation only. Hardware status remains unqualified.** This profile supersedes the proposed engine selection in HCPU-R1 for future E10 measurements. The previous lab evidence and August hardware records remain separate.

| Requirement | Applied rule |
|---|---|
| Inference | Both measured arms use the same pinned vLLM engine, Qwen2.5-7B-Instruct, BF16, one GPU and greedy decoding. There is no Transformers serving fallback. The Transformers model is an H0 numerical comparator only. The tokenizer library remains a vLLM dependency. |
| Enforcement | Require signed enforcement_mode=enforce, matching policy, real evidence, active bpf LSM, attached file_open and socket_connect hooks, EnforcementReady on the correct generation and leaf, and an effective enforcement value of 1. Reject default audit, simulated observations, benchmark and override paths. |
| Device control | A separately authorized preflight must show successful open and vLLM inference with permission, then a targeted EPERM with permission withheld, with identical device visibility. Require an attributed hook, syscall, process, thread, leaf, generation, image and boot, no earlier LSM rejection, and no loss. The two controls are outside the formal count. |
| Hardware | An external verifier must authenticate hardware, actual assignment, signer identity and boot, including fresh CPU/GPU evidence, certified non-exportable T key and the binding to D, P, T and recipient. Preflight cannot supply these facts. |
| Failure | Retain the observations and stop admission on missing evidence or a failed qualification. No audit downgrade, unsigned policy patch, disabled Secure Boot, alternative inference engine or unreviewed host changes. A complete adverse formal outcome still counts as observed. |

## Native policy path

The submitted operator defaults to audit when the signed exec request omits the mode. Its existing signed file policy accepts canonical device paths. The eBPF agent merges these paths with the dedicated device rules in file_rules. The test signs the exact paths before deriving P and checks that the operator and agent agree on both hashes. It tests the resulting plan, without attaching any hooks. No submitted source or CRD is changed.

The synthetic pair keeps /dev/nvidiactl and /dev/nvidia-uvm fixed and changes only the target permission on /dev/nvidia0. These paths are a minimal rule test. Determine the real canonical paths, runtime dependencies and device assignment on the independently verified worker before freezing the production allowlist. The Go test uses disposable Ed25519 keys and an offline fixture. The real decision must use the authorized signer.

## Reproduce locally

With the original operator, ebpf-agent and [HCPU-R1 support files](../HCPU-R1-20261217/README.md) available, run from the repository root using Python 3.12 with cryptography 50.0.2 and Go 1.25.0 with a populated module cache.

```powershell
$p = 'campaigns/r1-r2-cpu-v2-20261209/protocol/H100-R2-20261217'
python -B "$p/test_preflight.py"
python -B "$p/native_check.py"
```

The Python tests sign synthetic verifier receipts with test keys, including negative cases. The Go command loads temporary test overlays for the real controller and agent packages. The second test consumes the first test's signed token and derived policy. GOPROXY is disabled during replay. See [Python results](python-tests.txt) and [Go results](go-tests.txt). No test starts a Kubernetes or inference service.

## Integration boundary

Use preflight.load_engine as the E10 entry point in a future authorized runner. The older model_adapter.Engine is a low-level library. Do not call it directly. The public CLI only checks a receipt. It cannot start a VM, issue an approval, deliver a key or grant a client workload any right.

The consumer accepts an independently signed summary. See fixture() in test_preflight.py for the field layout only. The signing input is sorted compact JSON for the body, encoded as UTF-8 by canonical(). Pin the verifier's Ed25519 public key and expected context outside the workload. Require the externally fixed absolute deadline and a single-use session challenge. Reserve and consume the nonce in the external durable ledger. The local validator is stateless and cannot prevent reuse of the same receipt by itself. It checks a 15-second maximum receipt age at entry. The actual verifier must also check freshness at each release, host uncertainty, the signed D-to-P derivation, individual trace digests and native T signatures. It must not trust a client-supplied summary.

The paired hardware probes are separate from E10 formal requests. Use the same signed and pinned vLLM stack for the positive hardware preflight. Compare its outputs with the H0 reference under the [hardware procedure](../../review/HCPU/HCPU-R1-20261217/HARDWARE.md). Preserve the earlier requirement for an attributed network denial, EPERM, external marker non-receipt and positive network controls during the E10 violation trial. Do not reject an intentional negative trial solely because its T report is non-compliant. The preflight check applies to admission before that trial.

The receipt producer, live vLLM image, vendor evidence chain, continuously supervised release service and hardware controls are pending. The [historical H100 runs](../../review/HCPU/H100-20260810.md) did not demonstrate kernel enforcement. The choice of vLLM and enforce does not authorize an infrastructure change.
