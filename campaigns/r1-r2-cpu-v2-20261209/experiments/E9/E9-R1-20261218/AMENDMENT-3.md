# E9 · Collection amendment 3, after four evaluable trials

[Attempt P50-01-435feaa26e0f](sessions/20261218T153038Z-solo/slot-P50-01-435feaa26e0f/) received a Windows sharing error when replacing the public progress file immediately after its second periodic clock check at 15:50:19 UTC. The checkpoint writer was publishing at that time. The trace identifies the affected path and exception, without identifying which process held the file. The worker and pilot continued, but the clock thread exited. This leaves inadequate during-load and post-load clock coverage. The complete available archive is retained and excluded. Repeat this position from scratch.

The controller now appends human-readable progress outside the publication path. A transient access conflict on that optional log cannot stop sampling. Required writes retain strict validation and retry transient rename conflicts for up to 4.5 s. A failure before the generator is armed no longer requests a nonexistent worker statistics file. No change affects the agent, generator, recorded endpoints, deployment plan or inclusion thresholds.

The collector and [independent replay](check_trial.py) run separately. A [receipt](checkpoints/verified/) contains the archive digest, cryptographic and UID reconciliations, clock checks and selected counters for a completed measurement. For invalid attempts the receipt instead identifies the interruption and retains the available checks. A finished journal by itself does not qualify a trial.

## Baseline readiness

The [next preflight](sessions/20261218T155600Z-solo/) timed out before instrument installation. No LSM links were observed at the subsequent check. The startup check now waits up to 265 s for a consistent baseline agent, its three hooks and empty rule tables together, instead of allowing 45 s for maps after the first Ready indication. All baseline requirements still apply before setup.
