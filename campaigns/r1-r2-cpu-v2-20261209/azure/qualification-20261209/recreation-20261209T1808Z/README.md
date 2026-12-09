# Direct fixture Pod recreation qualification

The pilot recreates a single benign 34-byte file fixture under the same Pod name in a dedicated namespace. The placements are worker A, worker A, and worker B. Each Pod is independently identified by Kubernetes UID, container ID and the cgroup ID read on its worker. The two workers run the archived Linux kernel `6.8.0-1064-azure`. The control plane retains `6.8.0-1074-azure`. Separate RuntimeGuard and Tetragon 1.7.1 sessions use the same fixture, Pod placements and direct read observations. [Archived worker kernel qualification](../archive-workers-20261209T1517Z/README.md), [Tetragon inputs](../tetragon-file-20261209T1557Z/version-1.7.1/digests.json).

The first unrestricted read validates the fixture before installing either dedicated policy. During RuntimeGuard recreation the previous decisions and policies remain present. Their recorded bindings must refer to the earlier Pod UIDs. The pilot observes the new Pod before signing a fresh restriction, then checks the applied UID, generation, node and cgroup before rechecking the file. The comparator retains a single namespaced rule scoped to the unchanged Pod label. Its ordinary identity and label handling determines whether the denial follows the recreated workload. Each observed file result pairs the direct syscall probe with a separate read command. This is a pre-freeze qualification of direct recreation on a synthetic fixture.

The RuntimeGuard run seeded the fixture in the workload container before its fresh decision. The Tetragon run seeded the same bytes from an init container into the same emptyDir path. The Tetragon rule is scoped to the measured container so it can already be active when the replacement starts, while the init container still prepares the fixture. The difference in fixture initialization is recorded with the two execution commits. The observations concern the file access and identity semantics within these short runs.

RuntimeGuard recorded three distinct Pod UIDs and host/cgroup bindings. Both recreated Pods read the 34-byte fixture before receiving a fresh decision. The prior policies still referred to the earlier Pod UIDs. The fresh restrictions produced `EPERM` with zero bytes independently returned in both recreations, as in the original protected Pod. This observation characterizes the tested file rule during those three lifetimes. [RuntimeGuard observations](runtimeguard/qualification/recreation-observations.json).

Tetragon 1.7.1 also recorded three distinct Pod UIDs and host/cgroup bindings. The already-installed policy matched the same label after each recreation. Both recreated Pods returned `EPERM` and zero independently returned bytes at the first measured read, during the observation before any new policy action. NRI registered the measured container for each new UID on the intended worker. [Tetragon observations](tetragon/qualification/recreation-observations.json), [NRI registrations](tetragon/nri-recreation-registration.json).

| Placement and phase | RuntimeGuard before its fresh decision | RuntimeGuard after fresh enforcement | Tetragon first measured read | Tetragon after confirming the loaded rule |
|---|---|---|---|---|
| Original Pod on worker A | 34 bytes | `EPERM`, 0 bytes | 34 bytes before first policy | `EPERM`, 0 bytes |
| Same name on worker A | 34 bytes | `EPERM`, 0 bytes | `EPERM`, 0 bytes | `EPERM`, 0 bytes |
| Same name on worker B | 34 bytes | `EPERM`, 0 bytes | `EPERM`, 0 bytes | `EPERM`, 0 bytes |

These are individual file checks before the formal freeze. Continuously sustained activity, timing of transitions and the other operation classes remain open. No formal repetitions were contributed.

The fixture namespaces and Tetragon rendering were removed. The original RuntimeGuard manifests were reapplied. Both deallocation journals and the final independent Azure inventory confirm all four VMs deallocated. [RuntimeGuard replay](runtimeguard/independent-replay.json), [Tetragon replay](tetragon/independent-replay.json), [final VM inventory](final-power-state.json).

Replay the two records from the repository root.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
q="$camp/azure/qualification-20261209/recreation-20261209T1808Z"
python3 "$camp/azure/verify_recreation_records.py" \
  --record "$q/runtimeguard" --out /tmp/runtimeguard-recreation-replay.json
python3 "$camp/azure/verify_recreation_records.py" --tetragon \
  --record "$q/tetragon" --out /tmp/tetragon-recreation-replay.json
```
