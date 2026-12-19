# Endpoints and units

The [plan](PLAN.md) names the four ordinary lifecycle events. The [acquisition notes](ACQUISITION.md) specify the common 40 s observation cut set during calibration. Counts use a paired unit within each condition. Each pair uses two signed records and two independent reads of the local workload. Each group uses a single batch. A pilot is a separate batch with a different namespace. The name suffix identifies a repetition within one batch only.

| File in `results/` | Unit and interpretation |
| --- | --- |
| `counts.csv` | One row per condition. Counts of true pair attributes in `pairs.csv`. |
| `pairs.csv` | One row per study slot. `lifecycle` checks the expected pattern of identity changes, decision and token retention or replacement, and the original container's restart count and continuity. `signed_pair` checks the two report signatures. `new_report` requires different signed payloads and an increasing sequence on a retained Pod. `linked_pair` requires two linked states and a new report. |
| `states.csv` | One row per selected state, including the three accepted pilots and the separately reviewed A to B pilot. `linked` requires the placement and policy references, signed report identity and generation, derived decision and policy hashes, agent image, and a verified active policy with matching observed and applied generations. The report's authorization and conformance labels are displayed separately. |
| `verdicts.csv` | Policy decision and verification reason alongside signed report labels, hash agreement, generations and repetition numbers for each study condition and state. |
| `groups.csv` | One row per condition and state. The live leaf count sums observed workload containers. Each other count uses Pods within that state as the denominator. `report_group_listed` counts a reported ID appearing anywhere in the policy list. |
| `agreement.csv` | Additional offline checks per study pair. `both_agree` requires the report resource name and identifiers, decision reference, evidence mode, runtime image, recomputed policy specification hash and workload path list to agree in both states. `combined` also requires the expected lifecycle and both links. These fields are additional diagnostic results. They cannot change the collection-time decisions. |
| `attempts.csv` | One row per attempted batch. Sort by start, group by session. A held pilot is excluded from all study estimates. A reservation that stopped before a pilot has no attempt row. |
| `reservations.csv` | One row per Azure reservation, with elapsed seconds, a rate-based cost estimate and the final campaign ledger totals. Cumulative ledger totals include other studies. |
| `clocks.csv` | One diagnostic interval per worker and phase, for session admission and closure and for the three phases of completed batches and the reviewed A to B pilot. Other held-batch readings are retained in the session directories. |

## Selected container

The first state always uses the main workload. In the second state of `extra` the selected container is an additional ephemeral container. The main container is still present. A change of selected container ID in that group means the two containers differ. The main container ID is preserved in `main_cid`. In the three other conditions both states select the main workload.

Each observed cgroup leaf is identified on the named worker by boot and local ID. `applied_leaf` tests membership of the selected ID in the policy status list. `applied_live_leaves` covers every locally observed leaf for that Pod. `report_leaf` compares the single signed cgroup ID with the selected leaf. `report_workload` compares it with the original workload's live leaf at that state. `reported_live_leaf` accepts either live leaf when two are present. These are snapshot comparisons. Policy membership, a signed Pod report, and evidence about a specific container are distinct observations.

## Digests and timing

`token_sha256` hashes the wire serialization. `token_canonical_sha256` hashes canonical JSON for comparison with the operator's token digest. `payload_sha256` hashes the canonical payload. `report_digest` is recomputed from the signed evidence payload. The verifier uses an independently pinned public key per worker. `poll_elapsed_ns` is the controller's local elapsed time when the selected API poll started. `observed_ns` is the start of the corresponding local cgroup reading on the worker. They use independent clock domains and must never be subtracted.

In the restart group, `completed_restart` in the agreement table checks that the prior container ID in Kubernetes matches the first read, its exit code was zero and the reason was Completed. This additional check is blank for the other groups.

The field `pilot_linkage_pass` records the calibration outcome for the condition. A false value identifies the descriptive A to B follow-up in the [acquisition notes](ACQUISITION.md). The outcome of each individual measured pair is separate.
