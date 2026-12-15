# QCPU • collector process failure and checkpoint delivery

**Partial engineering qualification, 15 December 2026.** This [planned check](plan.md) supplements the [Azure test](../cloud/README.md) at 4f0504db53928b92443d2417be77268fbc1b76bb. The Azure test interrupted an export reader. This local test terminated the collector itself. Neither test contributes a formal repetition. No cloud allocation or GPU was needed for this extension.

## Collector result

The [exercise](exercise.py) ran the frozen Linux amd64 collector against an isolated kind v0.31.0 cluster with Kubernetes v1.35.0 and kubectl v1.35.11. The [session](run-01/session.json) pins the binary, node image and CRD. The six create or patch responses serve as an independent record of acknowledged updates. They concern two unsigned synthetic objects. Their labels encode the three successive states, without policy decisions or agent signatures.

| Stream | Observed markers | Interpretation |
| --- | --- | --- |
| [Interrupted](run-01/interrupted.jsonl) | 1 | SIGKILL after the first event. Reopening the same output failed as required. No close marker. |
| [New list](run-01/relist.jsonl) | 3 | The current state alone omitted marker 2. |
| [Historical watch](run-01/retrospective.jsonl) | 2, 3 | A separate four-second watch requested the history after resource version 481 and returned versions 482 and 484. |
| [Fresh attempt](run-01/retry.jsonl) | 1, 2, 3 | Distinct name and UID, three live events in order, clean close. |

The [analysis](replay.py) compares identities, versions and markers with each API response. It treats resource versions as opaque identifiers. The four streams contain 15 lines including control records. The repeated observation of marker 3 in two sources represents one update. The [result](result.json) keeps the first attempt incomplete. No timestamps were imputed and no retrospective update was counted as a live observation. The disposable cluster was removed.

**Operational rule.** Preserve any interrupted journal under its original attempt ID. Treat it as incomplete. A new list cannot establish continuity. Use a separate bounded historical watch for diagnostics only if the server still retains the last recorded cursor. If the protocol permits a technical retry, use a fresh attempt ID and an independent output file for the full prescribed unit. A successful historical watch gives no assurance after compaction, disk failure or loss of the server. Automatic gap-free recovery of live measurements remains unqualified.

## Publication checks

The [dispatcher](dispatch.py) accepts one explicitly reviewed parent and child commit at a time in an owner-only private state directory. It requires the initial receipt from [checkpoint.sh](../checkpoint.sh). A writer lock, a durable queue slot and an exact remote parent check prevent concurrent publication and overwrites. The writer compares every archived file against the manifest and rejects unlisted content or symlinks. A repeated confirmation for the same tip retains the original publication time. It never stages working files.

The [tests](test_recovery.py) ran against a temporary bare Git repository using file transport only. [All 11 checks](controls.log) passed. Three check collector evidence, including missing, duplicated, reordered and incomplete data. Eight check publication, including a real detached local writer, concurrent submissions, restarts before and after confirmation, a newer remote tip, an unlisted file, and the 50 and 60 minute boundaries. The time offsets were simulated. No hour-long remote availability claim follows.

For an authorized active session the supervisor can run the following from the repository root in separate processes, using an absolute private STATE path outside the checkout. The producer must first reconcile partial streams, screen the selected data, generate a complete manifest, commit the reviewed snapshot, and supply its exact parent and SHA.

```bash
Q=campaigns/r1-r2-cpu-v2-20261209/qcpu
python3 -B "$Q/recovery/dispatch.py" "$STATE" serve
# From the producer after review
python3 -B "$Q/recovery/dispatch.py" "$STATE" queue "$PARENT" "$SHA"
```

Delivery is attempted every five seconds when ready. An exhausted network retry cycle leaves the item queued and schedules another attempt after a minute. A missing checkpoint at 50 minutes, a delivery failure or a late confirmation leaves a persistent hold. A supervisor must check this flag before launching any new block and monitor the writer independently. The dispatcher cannot prepare missing snapshots or stop experiments. Stop the worker after the last remote receipt. An unattended end-to-end campaign over a full publication interval remains untested.

## Reproduction

From a Linux checkout with the frozen source commit available, run

```bash
bash campaigns/r1-r2-cpu-v2-20261209/qcpu/cloud/reproduce.sh
```

This includes the earlier cloud and local replays, the new offline controls, and a byte comparison of the recorded recovery result. To repeat only the new checks, run `python3 -B campaigns/r1-r2-cpu-v2-20261209/qcpu/recovery/test_recovery.py`. No cluster is needed for either replay. For a separate local live drill with Docker, kind and kubectl, pass the rebuilt collect-evidence binary and a nonexistent output directory to exercise.py. The replay script accepts that directory. Fresh identities and timestamps will differ.

The optional BPF lock was outside this local exercise. The [agent entry point](../../../../ebpf-agent/cmd/agent/main.go) requires its explicit startup option in enforce mode. The two Azure inventories show no active lock link. No resistance to tampering is inferred. External review remains pending.
