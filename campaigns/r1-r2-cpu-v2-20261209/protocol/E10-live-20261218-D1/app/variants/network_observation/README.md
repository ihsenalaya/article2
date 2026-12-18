# Offline network observation for one D1 violation attempt

This package reads ordinary archived files on a separate machine. It contains no collection callback, tracefs writer, BPF program or attachment, kernel reconfiguration, key release, network request or guest invocation. All kernel, tracing and enforcement settings remain unchanged. The reader cannot recover events that were never recorded. It works on detached copies even when the measured host disallows access to tracefs.

## Sources and interpretation

| Source | Available evidence | Limit |
|---|---|---|
| Signed command and guest response 9 | Ed25519 command, RSA-PSS result, one predeclared RFC 1918 IPv4 socket after three batches, namespace PID and TID, guest monotonic interval, errno, send and timeout status | The response alone does not establish a kernel verdict |
| S trace export | Host TID, monotonic entry and return times, syscall return, clock selection, boot and per-CPU loss statistics | Printed times have microsecond resolution. The sockaddr pointer does not attest an IP address or port |
| H100 A4 logging overlay | Device event for /dev/nvidia0 | No connection event |
| H100 A5 logging overlay | H0_DENY with timestamp, cgroup, host TGID and event type 3 for a denied connect decision | The empty path carries no port, TID, IP or mode. An isolated event is recorded as partial |
| S instrumented agent | Timestamp, host PID and TID, leaf, port, decision and hook mode | Mode 1 identifies an LSM hook capable of denial. The active enforcement maps and policy are separate requirements |
| Independent signed witness | Two distinct positive controls on the same listener, target marker outcome, loss and timing bounds, externally acquired kernel record | The witness must independently support every asserted field, including IP. No row is generated from incomplete A5 data |

The historical implementation is in `experiments/S/S00-R3-20261216-A3-02/capture.py` and `kernel.py`. That capture was limited to worker A and filtered process names for the S probe. It does not record a vLLM process by default. The S-only telemetry overlay is `protocol/S00-R1-20261216/instrument.py`. The two H100 logging sources are `protocol/H100-activation-20261218-A4/build.py` and `protocol/H100-launch-20261218-A5/build5.py`. Their different output contracts are preserved.

A fully attributed result requires one admissible call on the expected main thread, one matching S-format verdict and the independent signed kernel record specified by the D1 witness contract. The reader compares the trace presentation within one microsecond of that record. It rejects duplicate or unpaired calls, missing trace records, unmeasured CPUs, consumed or dropped events, drift in the boot or target, unknown loss and excess uncertainty. The local and intersite budgets are 2 and 50 milliseconds respectively. No host-to-host monotonic times are subtracted.

A successful marker observation remains visible even when the local trace is ambiguous. A missing marker, a timeout or a different kernel and user return cannot prove denial. A nonblocking connect can return EINPROGRESS before a later userspace outcome. Such disagreement limits the kernel join and does not erase the receiver observation. Missing or restricted telemetry must be reported as unavailable. Do not infer fields from the intended policy, disable lockdown, attach a second ring-buffer consumer, or present the historical S decoder as a H100 observer.

The reader checks one signed command and response only. Run the independent negative transaction review, the runtime and policy checks, the native signature and chain verification, the witness provenance review and the retirement checks separately. A verified join never authorizes a key and does not establish why a broker refused a fourth request.

## Use on detached files

The Pod directory supplies `pod-record`, `transaction/expected`, `transaction/verifier-pub`, the signed command 9, `transaction/rx-0009` and `transaction/guest-network`. Pass the signed before and after envelopes as saved by the independent witness adapter, and a single raw agent stream without concatenating overlapping snapshots. Supply independently known public keys as hexadecimal strings and archival SHA-256 commitments from outside the guest. The approved CPU count is the number of per-CPU statistic records expected for this observer.

```powershell
python -B observe.py $ClosedPod `
  --context-sha $ContextPin --command-public $CommandPublicHex --witness-public $WitnessPublicHex `
  --before-file $Before --after-file $After --agent-file $AgentLog --agent-sha $AgentPin `
  --trace-dir $Exports --begin-sha $StartPin --end-sha $EndPin --cpus $ExpectedCPUs
```

The optional trace directory contains `trace-begin.json` and `trace-end.json`. Omitting the trace arguments yields a partial diagnostic. Exit status 1 reports malformed or unverifiable inputs. Status 2 reports a missing or incomplete kernel join. Status 0 means the sources matched. Inspect the effect separately. The CLI omits raw identifiers, markers and socket addresses.

## Tests

```powershell
python -B -m unittest -v test_observe
python -B replay_s.py $ArchivedSR3001 --cpus 8
```

The ten synthetic tests use real cryptographic operations and synthetic telemetry. The second command replays the archived S capture solely to validate the input format. The process had 1,000 agent events. The initial namespace-to-host mapping identified 168 calls on the main thread. All 168 matched uniquely, with 80 returns of −1 paired with denied decisions and 88 returns of zero paired with allowed decisions. The other 832 calls are outside this main-thread format regression. No D1 signature, H100 observation or new hardware experiment is implied.
