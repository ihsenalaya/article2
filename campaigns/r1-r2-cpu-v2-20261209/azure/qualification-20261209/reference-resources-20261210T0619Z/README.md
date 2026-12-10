# Azure reference load with aligned guest resource collection

Ten Pods on `runtimeguard-worker-a` offered 16,200 operations over the 180 s measurement window after 60 s of stabilization. They completed 16,200 within the window and reported 0 errors. The independent TCP listener recorded 7,201 accepts including the positive control. [Operations](qualification/reference-summary.json), [OCI identity](qualification/reference-image-inventory.json), [listener](qualification/reference-listener.jsonl), [throughput figure](reference-throughput.pdf).

Guest active CPU includes user, nice, system, IRQ and softirq counters. Memory available is the minimum over the sampled window. Component CPU is already included in the guest scope and is available by cgroup. The pilot listener ran in its own transient service for cgroup attribution. The reference uses the independent TCP listener and has no protection-system verifier.

| Azure role | Samples | Guest active CPU (s) | Minimum available memory (GiB) | Max sampling-start delay (ms) |
|---|---:|---:|---:|---:|
| active-worker | 182 | 16.68 | 30.27 | 98.431 |
| second-worker | 182 | 6.38 | 30.38 | 44.814 |
| control-plane | 182 | 14.04 | 14.25 | 94.402 |
| pilot | 182 | 0.91 | 15.04 | 7.689 |

Elapsed time between recorded boundary sample starts ranged from 179.902 to 179.993 s. Resource deltas use those observed sample starts without interpolation. The outer bounds of the peer offset changes relative to the pilot across the two calibrations were -0.986 to -0.144 ms.

The plan translates the active worker's monotonic measurement window using the private pre-window clock exchanges. The post-window exchanges describe the clock offsets at collection close. [Resource replay](qualification/node-resources.json), [raw node journals](qualification/node-journals/), [clock plan](qualification/resource-clock-plan.json), [pre-window clocks](qualification/resource-clock-before-raw.json), [post-window clocks](qualification/resource-clock-after-raw.json).

This attempt is a pilot and contributes zero formal repetitions. The matching protected conditions still need aligned resource measurements and the common experimental protocol remains open.

Azure independently reported all four campaign VMs deallocated after the attempt. A dedicated SSH public key was added to the existing campaign user and verified host public keys were obtained through Azure management. Private access material and deployment snapshots remain on the workstation. [Execution code](execution-code-commit.txt), [Azure power states](final-power-state.json).

## Replay

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/reference-resources-20261210T0619Z"
work=$(mktemp -d)
python3 "$camp/azure/replay_reference_load.py" --record "$record" --out "$work/replay.json" \
  --csv "$work/throughput.csv" --classes-csv "$work/operation-classes.csv"
cmp "$record/replay.json" "$work/replay.json"
cmp "$record/throughput.csv" "$work/throughput.csv"
python3 "$camp/scripts/replay_node_resources.py" --clock-plan "$record/qualification/resource-clock-plan.json" \
  --journals "$record/qualification/node-journals" --out "$work/node-resources.json"
cmp "$record/qualification/node-resources.json" "$work/node-resources.json"
```
