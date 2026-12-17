# E3-R2-20261217-A — updates during execution (R1.4) — aborted

Status: **aborted during the formal slot; no result.** Superseded by `E3-R2-20261217-B`, which has the same protocol, tooling and sample size.

What happened. The lease opened on 2026-12-17 at 21:43 UTC. The calibration slot `EP-01` was evaluable (published with the series). The formal slot `E3-001` started at 21:49:15 UTC and was
stopped at about 21:54:26 UTC, during its third level (10 replacements per second), by the idle limit of the lease supervisor: 300 s without a new durable stage of the acquisition. The controller
of this series recorded a stage only after each slot, and a slot lasts about seven minutes. The supervisor stopped the controller and released the lease; the machines were deallocated and the release was
confirmed. In the next session the leftover Pod, its namespace, its policy, its decision and its evidence object were removed, and the kernel maps were verified empty.

What is kept. `aborted/E3-001/` holds the files of the pilot for that slot as they were when it was stopped (the signed-decision batches are not included: only their public hashes in `records/E3-001/issuer-*.jsonl`).
The slot has no `complete.json`, no `SHA256SUMS` of its own, was never audited and is not counted. It is not published as a result and no figure is derived from it.

Cause and correction. The idle limit is a safeguard against a hung controller and is unchanged. Series B records a durable stage at every signed batch and every end of level (the number of stages only), so that
the supervisor sees progress at least every two minutes in a slot of seven.
