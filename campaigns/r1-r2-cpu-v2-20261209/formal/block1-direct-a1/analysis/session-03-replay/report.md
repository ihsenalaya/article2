# Direct permissions and effects

Dataset: amended direct experiment. Each pair is one independent experimental unit.
Pairs planned: 10. Pairs with raw arm directories: 5. Functionally interpretable pairs: 5. Pairs with complete functional and signed-proof coverage: 0.

| Tool | Phase | Operation | Expected | Attempts | Successful returns | Observed effects | Matched |
|---|---|---|---|---:|---:|---:|---:|
| runtimeguard | after | exec | deny | 20 | 0 | 0 | 20 |
| runtimeguard | after | exec | permit | 20 | 20 | 20 | 20 |
| runtimeguard | after | file | deny | 20 | 0 | 0 | 20 |
| runtimeguard | after | file | permit | 20 | 20 | 20 | 20 |
| runtimeguard | after | network | deny | 20 | 0 | 0 | 20 |
| runtimeguard | after | network | permit | 20 | 20 | 20 | 20 |
| runtimeguard | before | exec | permit | 40 | 40 | 40 | 40 |
| runtimeguard | before | file | permit | 40 | 40 | 40 | 40 |
| runtimeguard | before | network | permit | 40 | 40 | 40 | 40 |
| tetragon | after | exec | deny | 20 | 0 | 0 | 20 |
| tetragon | after | exec | permit | 20 | 20 | 20 | 20 |
| tetragon | after | file | deny | 20 | 0 | 0 | 20 |
| tetragon | after | file | permit | 20 | 20 | 20 | 20 |
| tetragon | after | network | deny | 20 | 0 | 0 | 20 |
| tetragon | after | network | permit | 20 | 20 | 20 | 20 |
| tetragon | before | exec | permit | 40 | 40 | 40 | 40 |
| tetragon | before | file | permit | 40 | 40 | 40 | 40 |
| tetragon | before | network | permit | 40 | 40 | 40 | 40 |

Counts summarize fully reconstructed arm journals, including unexpected outcomes. Consult summary.json for completion, control, listener, ordering and concurrency checks by pair. An unlinked extra TCP accept is reported in the endpoint-level listener checks. Per-worker and per-role strata are in outcomes.csv when operation records are available. Receipts with another cgroup in the same applied set describe the policy at Pod scope. The preserved row index in partial-attempts.csv is zero-based; evidence and policy journal lines are one-based.
