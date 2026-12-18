# E10 network denial after three batches

**Readiness study, 18 December 2026. This series has 0/10 hardware observations.**
The [ten scheduled slots](../E10-20261218-D12/network-next/plan/schedule.json) remain unconsumed.
The [earlier endpoints](../../experiments/HCPU/E10-20261218-D12/README.md) keep their own denominators.
No model was invoked and no key was issued by a production service in this replay.

## Reproduction

Use a fresh checkout, Python 3.11 or later and the cryptography package (tested with 50.0.2).
From the repository root run

```sh
python -B campaigns/r1-r2-cpu-v2-20261209/protocol/E10-network-20261218-N1/replay.py
```

The runner verifies the local file manifest and requires 39 tests with no skips.
It stages Python sources in a temporary directory. Test credentials and documents are ephemeral.
The network tests use in-memory doubles. They need no account, hardware, registry or cluster.

| Unit | Tests | Observation and limit |
| --- | ---: | --- |
| [Kernel and receiver](kernel/test_adapter.py) | 9 | Bind a unique thread, leaf, verdict, return and marker. Reject altered identities, incomplete intervals, unsigned substitutions and ambiguous events. The Go examples serve as format fixtures. |
| [Fourth request](kbs/test_adapter.py) | 17 | Replay selected C2 functions with synthetic verifier output. Check record binding, expiry, loss, grant and denial paths and the detached ten-row projection. |
| [Acquisition order](test_stage_network.py) | 9 | Exercise the fourth transaction in the staged D1 continuation. Retain the request outcome and partial observations across service, acknowledgment and storage exceptions. Refuse a different variant or source. |
| [Staged service and workload](test_staged_integration.py) | 4 | Run the instrumented broker, D1 gate, synthetic recipient and receipt checks. Cover a refusal, a grant under a conforming report, a modified receipt and the absence of a positive receiver. Native verifier stdout and socket results are simulated. |

## What changes in the candidate

The [stage function](stage_network.py) accepts the pinned D1 source only. The new path is restricted to the violation variant.
The observer samples the actual decision time in the controller process and passes that same second to the existing assessment.
It records the corresponding monotonic sample and commitments to the accepted inputs and verdict.
It adds no disk write between the response and receipt. The separate record is saved even if the request or acknowledgment raises an exception.
A process crash before the write can still leave a partial transaction. Preserve the journal, hold that slot and never replay a consumed request.
An unknown decryption count stays unknown. The synthetic grant recorded a grant by the service with no payload or decryption at the recipient.
Those observations are distinct.

The [telemetry generator](agent/telemetry.py) emits a single record format for one private laboratory IPv4 address and TCP port.
The example address is synthetic. The event preserves both host identifiers, the leaf, kernel timestamp, hook mode, decision and destination.
The previous denial message lacks attribution fields. A denial decision alone cannot establish the return value.
The observer changes the user-space binary. The embedded BPF object and policy logic were held fixed.
Recheck loss, latency and both permissions on the final deployed binary before acquiring new observations.
The recipient identifier is SHA-256 over the decoded public key in DER SubjectPublicKeyInfo format.
The session and Pod UID use domain-separated commitments.

## Evidence needed on the bench

1. Confirm independent placement of the CPU receiver, authenticated transport, pinned keys, private routing, clock bounds and signed positive frames on both sides of the attempt. A separate process in the GPU guest shares its kernel.
2. Keep the decision active and verify the applied policy, recipient, actual container leaf, generation and platform allocation. Preserve three delivered batches and thirty classifications per trial. Use a fresh Pod, challenge and marker for each slot.
3. Associate syscall entry and return on the same thread with the hook, container and independent marker. Require complete traces and clock uncertainty at most 2 ms locally and 50 ms across hosts. A receipt despite a denial remains an observed effect. Attribute a kernel refusal only with a unique verdict, EPERM and absence of the marker in a complete receiver window.
4. Save the original signed request, native report, response, ledger and receipt before testing the hypothesis. Verify the absence of loss and distinguish validity, compliance, key release, payload and decryption. Preserve only commitments in public projections. Repeat the decision on the same inputs with the compliance condition removed, with no release capability. Attribute a denial to the report only if that change explains the outcome. A receipt before the workload deadline requires its own temporal evidence.
5. The [D12 review](../E10-20261218-D12/network-next/review/check.py) still requires the complete inventory. Authenticate private manifests independently. A row cannot supply its own trusted pins. Neither this review nor the synthetic tests certify live placement, clocks, cryptographic hardware, absence of unobserved traffic, or actual non-delivery.

## Separate local checks

The [offline agent summary](agent/build-summary.json) records the first Go pass on a private copy of the D12 sources, with a synthetic destination. The D12 executable was reproduced byte for byte before instrumentation. The test binary contained the original BPF object. The initial Go run passed 67 tests and subtests with six skips. The public Python command does not compile that private build.
The paired R5 replay subsequently exercised the skipped signed-application test on the draft agent. All 34 assignment subtests and 16 negative controls matched the archived synthetic reference. Five tests remain unexecuted.
The kernel tests require an isolated guest or privileged BPF maps. The TPM test needs a disposable emulator.
The [private replay summary](offline.json) records the local inventory and hashes. The 39 public tests are included in the private total.
The private build, signed artifacts, SQL database, identities and raw logs are outside this release.
