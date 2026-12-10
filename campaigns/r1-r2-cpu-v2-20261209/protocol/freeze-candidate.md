# Pre-freeze review

**The protocol remains unfrozen, with zero completed formal repetitions.** The review records the requirements fixed by V2, the pilot inputs verified from the published archive, and the fields that still require a formal selection. [Machine-readable candidate and evidence digests](freeze-candidate.json), [original V2](roadmap-v2-original.md), [formal status](../formal/STATUS.md).

## Verified inputs

| Item | Recorded and verified |
|---|---|
| Protocol and provenance | The workstation `prompt.md` matched the versioned execution instructions byte for byte. Its V2 annex also matched the versioned original. All 33 matrix entries report zero formal repetitions. The historical `artifacts` tree matched the Zenodo `v1.0.0` Git baseline. |
| Design specified by V2 | 30 paired blocks, 15 per worker. Reference, Tetragon and RuntimeGuard on the same worker within each paired block. Ten workloads, five per role. Each condition has 60 s of stabilization and 180 s of measurement. The draft scheduling test reproduced an identical order with the same test seed. All six condition orders appeared five times globally, with each condition in each position five times per worker. The empty-input analysis kept all 30 blocks missing with null estimates. |
| Effective pilot topology | Two D8s_v7 workers, a D4s_v7 control plane and a D4s_v7 pilot VM in the dedicated East US 2 group. The Kubernetes nodes reported Ubuntu 22.04.5, Kubernetes v1.30.14 and containerd 2.2.1. The workers used `6.8.0-1064-azure` and the control plane used `6.8.0-1074-azure`. A new Azure inventory confirmed all four VMs deallocated. |
| Images, policies and binaries | The inventory records both internal OCI manifests, four observed Tetragon component image IDs, the chart rendering digest and executed policy and workload manifests. The chart decompressed to the digest listed by both later pilots. The `g1-runner` and `verify-evidence` binaries were independently rebuilt byte for byte from the reconstructed pilot build states. |
| Published results | The workload and node-resource summaries reproduced byte for byte for all three conditions. Both direct mixed-role replays, the Tetragon file-level audit, and the two cryptographic receipt replays matched their published outputs. Tests passed for rule replacement, policy logic, the workload, the direct probe, evidence verification and evidence collection packages. |

The recorded live verifier used 341,359 µs of component CPU and accepted 60 receipts inside the measured interval. Both protected conditions completed 16,200 operations in 180 s. These results establish pilot performance for the recorded configurations. The permission-differentiated role pilot establishes direct effects for its four Pods in a separate configuration. The 90 operations/s load remains a candidate for the formal design. [Resource and live-verifier pilot](../azure/qualification-20261209/metered-verifier-20261210T0710Z/), [direct-role pilot](../azure/qualification-20261209/mixed-roles-20261210T0740Z/).

## Open requirements for the formal selection

| Requirement | Evidence available | Missing result or decision |
|---|---|---|
| Functional coverage and protected effects | The direct exec, file and TCP effects match on the two workers with opposite roles. | The remaining variant coverage in the functional matrix is open. Cases requiring reproduction of a protection bypass are outside the executable scope of this review and remain marked unexecuted. Any change to the protocol's required coverage requires the decision specified in the execution instructions. |
| Equivalent common observation scope | Both tools have a working positive workload and independent effect controls. The verified Tetragon export index locates 27,118 additional identical occurrences within source files. | Qualify the intended observation scope and record how multiplicity affects interpretation. Document any residual effects of isolating each tool and verify the configured hooks and modes for the selected conditions. |
| Ten workloads with distinct role permissions | The paced pilot used ten named Pods with uniform permissions. The direct role pilot used different permissions on four Pods. | Verify the two permission profiles together with the common paced workload of ten Pods, on the workers used for the formal pairing. |
| Transitions and clocks | Short pilot runs recorded signed changes and recreation, and the resource windows contain private clock probes. | Complete transition qualification under load with polling and watch, separate effect and verification timestamps, and record clock uncertainty for the same cycles. |
| Capacity, offered rates and loss observation | Kubelet reported 110 allocatable Pod places per worker. The independent wrapper tracer matched 100 fixture opens locally. | Verify 100 workloads actually active, qualify the update and event rate ranges, record effective buffer and interval proof behavior, and retain the historical 26-event difference as unresolved while its cause remains unestablished. |
| Formal environment and reproducibility | The pilot artifacts record image identities, code origins, hashes, node versions and some effective policies. | Complete the effective formal inventory including operator image identity, CNI and kernel configuration, map and buffer settings, protection and control manifests and verified retrieval or reproduction of every image from the final inputs. |
| Protocol release | The draft validation and exclusion criteria and tested schedule generator are available. | Record the selected clean source commit, final inputs, rates, thresholds, schedule and analysis seeds, and the accepted validity and exclusion criteria after pilot closure. A change to a released input requires a recorded assessment of the affected measurements. |

The corresponding fields in the [candidate inventory](freeze-candidate.json) remain null until selected under the V2 procedure. The schedule test used seed 1 as a software check. Its CSV and empty-input analysis are outside the experimental results.

## Verification commands

Verify the versioned evidence and then apply the replay recipes linked above. The package tests and schedule checks run on the workstation.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
(cd "$camp" && sha256sum --quiet -c SHA256SUMS)
git diff --exit-code v1.0.0 -- artifacts
go -C ebpf-agent test ./internal/loader ./internal/policy
go -C operator test ./cmd/perf-workload ./cmd/g1-runner ./cmd/verify-evidence ./cmd/collect-evidence
work=$(mktemp -d)
python3 "$camp/scripts/paired_order.py" --workers runtimeguard-worker-a runtimeguard-worker-b \
  --seed 1 --out "$work/test-order.csv"
```

The `binary_rebuilds` entries in [freeze-candidate.json](freeze-candidate.json) give the VCS base and executed commit for each pilot binary. In an isolated worktree at the recorded base, apply the recorded commit difference before building. Go 1.27.4 embeds the base commit and dirty status in those binaries. Building directly from the later review commit produces a different digest because of that build metadata.

```sh
# Set base, executed and name using one binary_rebuilds entry.
git worktree add --detach "$work/build-$name" "$base"
git diff --binary "$base" "$executed" -- operator "$camp" > "$work/$name.patch"
git -C "$work/build-$name" apply "$work/$name.patch"
CGO_ENABLED=0 go -C "$work/build-$name/operator" build -trimpath \
  -o "$work/$name" "./cmd/$name"
sha256sum "$work/$name"
git -C "$work/build-$name" apply -R "$work/$name.patch"
git worktree remove "$work/build-$name"
```
