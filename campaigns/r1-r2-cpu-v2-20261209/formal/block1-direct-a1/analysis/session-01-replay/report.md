# Direct permissions and effects

Dataset: amended direct experiment. Each pair is one independent experimental unit.
Pairs planned: 10. Pairs with raw arm directories: 1. Functionally interpretable pairs: 0. Pairs with complete functional and signed-proof coverage: 0.

| Tool | Phase | Operation | Expected | Attempts | Successful returns | Observed effects | Matched |
|---|---|---|---|---:|---:|---:|---:|
| runtimeguard | after | exec | deny | 4 | 0 | 0 | 4 |
| runtimeguard | after | exec | permit | 4 | 4 | 4 | 4 |
| runtimeguard | after | file | deny | 4 | 0 | 0 | 4 |
| runtimeguard | after | file | permit | 4 | 4 | 4 | 4 |
| runtimeguard | after | network | deny | 4 | 0 | 0 | 4 |
| runtimeguard | after | network | permit | 4 | 4 | 4 | 4 |
| runtimeguard | before | exec | permit | 8 | 8 | 8 | 8 |
| runtimeguard | before | file | permit | 8 | 8 | 8 | 8 |
| runtimeguard | before | network | permit | 8 | 8 | 8 | 8 |
| tetragon | after | exec | deny | 4 | 0 | 0 | 4 |
| tetragon | after | exec | permit | 4 | 4 | 4 | 4 |
| tetragon | after | file | deny | 4 | 0 | 0 | 4 |
| tetragon | after | file | permit | 4 | 4 | 4 | 4 |
| tetragon | after | network | deny | 4 | 0 | 0 | 4 |
| tetragon | after | network | permit | 4 | 4 | 4 | 4 |
| tetragon | before | exec | permit | 8 | 8 | 8 | 8 |
| tetragon | before | file | permit | 8 | 8 | 8 | 8 |
| tetragon | before | network | permit | 8 | 8 | 8 | 8 |

Counts summarize fully reconstructed arm journals, including unexpected outcomes. Consult summary.json for completion, control, listener, ordering and concurrency checks by pair. An unlinked extra TCP accept is reported in the endpoint-level listener checks. Per-worker and per-role strata are in outcomes.csv when operation records are available. Receipts with another cgroup in the same applied set describe the policy at Pod scope. The preserved row index in partial-attempts.csv is zero-based; evidence and policy journal lines are one-based.
