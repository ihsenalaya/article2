# Direct execution and TCP qualification

This pre-freeze pilot uses the archived worker kernel `6.8.0-1064-azure` on both dedicated workers. The control plane uses `6.8.0-1074-azure`. The RuntimeGuard and Tetragon conditions use the same `g1-runner` binary, scratch paths, private endpoints, Pod configuration and phase checks. Each tool runs in a separate qualification session. The Tetragon condition uses the previously verified 1.7.1 chart and NRI integration. [Kernel qualification](../archive-workers-20261209T1517Z/README.md), [Tetragon inputs](../tetragon-file-20261209T1557Z/version-1.7.1/digests.json).

The exerciser invokes two harmless executable fixtures in each worker Pod. Each successful execution writes a distinct fixture marker, and the fixture selected for denial exits with code 1 after writing its marker in the positive control. A separate command reads the markers. The runner also attempts two ordinary TCP connects from the same Pod and sends distinct observation markers after connection. Two independent processes bound to the private pilot VM IP receive the TCP connections and markers. There is one attempt for each operation and target in each phase. The probe's existing warmup also runs the allowed exec fixture and is recorded separately in stderr.

Before the rule, both targets must execute and both listeners must receive a marker. After the rule, the allowed targets must still produce those effects. A refused exec requires a recorded failed start with `EPERM` and the absence of its marker. A refused connect requires `EPERM`, no corresponding listener marker, and the expected accept count while both listeners remain live. RuntimeGuard applies signed per-Pod decisions with the current UID and cgroup. Tetragon uses a namespaced policy for the disposable fixture labels and must report enforcement counters for the tested denials. Probe rows, independent observations and effective policies are archived separately.

The RuntimeGuard run applied the signed policy generation 2 in real mode on both workers. Both exec and TCP positive controls continued to succeed and both restricted operations returned `EPERM` on each worker. No restricted exec marker appeared after application. The allowed listener accepted four connections and the restricted listener accepted two, with the latter two both belonging to the positive phase. [RuntimeGuard raw command records](runtimeguard/qualification/), [recorded verification](runtimeguard/qualification/direct-operations-summary.json).

The network comparison concerns the two named TCP/IPv4 endpoints. RuntimeGuard uses a network default deny and permits only the allowed port on the private pilot address. The Tetragon fixture policy selects the restricted port on the same address for denial. The two policy configurations can differ for destinations outside this pilot. [RuntimeGuard replay](runtimeguard/independent-replay.json), [RuntimeGuard deallocation](runtimeguard/deallocation.jsonl).

Tetragon 1.7.1 enabled both LSM hooks and verified NRI registration for both fixture Pod UIDs. It reproduced the direct execution and TCP results, including the independent marker checks. Each worker reported two Tetragon overrides after the probes. [Tetragon raw command records](tetragon/qualification/), [NRI workload registrations](tetragon/nri-fixture-registration.json).

| Condition | Workers with successful permitted exec and TCP controls after the rule | Workers with both restricted operations returning `EPERM` | Allowed-port accepts | Restricted-port accepts before / after |
|---|---:|---:|---:|---:|
| RuntimeGuard | 2 | 2 | 4 | 2 / 0 |
| Tetragon 1.7.1 | 2 | 2 | 4 | 2 / 0 |

This pilot used one attempt for each operation and target per phase and worker, plus the recorded exec warmups. It established the common direct effects for the fixtures. It supplied zero formal repetitions and leaves syscall variants, Pod recreation, remaining common pilot controls and the experimental freeze open.

A bounded Tetragon exporter snapshot contained 10 exec and one TCP override event for worker A, and three exec and 11 TCP override events for worker B. The replay matched the policy, Pod UID, target and action for these events. The action counters reported two overrides per worker and the independent effect records describe one restricted exec and one restricted connect per worker after policy application. Exported event totals have no one-to-one interpretation as operations in this capture. [Bounded snapshot](tetragon/fixture-lsm-export-snapshot.json).

Both listener processes and fixture namespaces were removed at the end of their respective sessions. The Tetragon rendering was removed and the original RuntimeGuard manifests reapplied. The deallocation journals and the final independent Azure inventory confirm all four VMs deallocated. [Tetragon deallocation](tetragon/deallocation.jsonl), [independent VM inventory](final-power-state.json), [Tetragon replay](tetragon/independent-replay.json).

Replay both records from the repository root.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
q="$camp/azure/qualification-20261209/direct-operations-20261209T1635Z"
for condition in runtimeguard tetragon; do
  python3 "$camp/azure/verify_direct_ops_records.py" \
    --record "$q/$condition" --out "/tmp/direct-operations-replay-$condition.json"
done
```
