# D1 functional comparison · 19 December 2026

The author approved 40 positive functional observations on the four existing CPU VMs. The comparison covers ordinary identity changes and a permitted read of a public 34-byte marker. It does not test access before activation, prohibited operations or network access. No conclusion about protection at startup or a ranking of the tools follows. The full security protocol is outside this dataset.

## Design

[Fixed roster](roster.csv). For each tool, a separate one-pair A to B calibration checks the acquisition on both workers. Measure ten distinct same-name A to A replacements and ten same-name A to B replacements. In each cell the ten pairs share a namespace, a worker and collection conditions. Each replacement has the same Pod name and labels as its predecessor and a fresh UID. The two sides of a pair are successive, with retirement checked between them. Counts are descriptive, without an independence assumption. Neither the pilots nor the [historical records](archive/summary.json) contribute to the 40 observations.

All Pods have the same digest-pinned BusyBox image, an unprivileged user, no mounted service account token and a read-only filesystem. The same immutable ConfigMap mounts the public marker at the same path for both tools. The marker is the ASCII string `Public D1 functional observation.` followed by one line feed. The pilot requests a single non-interactive read by the application container per state. It records the command exit status and returned bytes. No other workload operation is tested. Collection uses the first complete policy observation after a common 40 s minimum delay on the controller's monotonic clock. For the first side the delay starts after the in-batch QCPU exchange. The second side starts after deployment and any issuance. Policy disagreement does not select a retry.

## Recorded outcomes

- Identity requires identical names, changed Pod, container and local cgroup identities, and placement on the intended worker. Read the populated cgroup on the worker between two Pod snapshots. Include the boot ID. Compare no absolute timestamps between machines.
- A successful read requires zero exit code and the exact marker bytes. A pair requires both reads. Technical failure to obtain a completion receipt remains separate.
- RuntimeGuard retains its baseline manager and node agents. Each new Pod receives a fresh ordinary lab placement scoped to its own UID. The fixture uses synthetic upstream metadata. The policy indicator requires an active verified policy of the applied generation on each side. Report linkage separately requires the identity, signed report, hashes, agent and generation checks of E4-ID for each side. Keep rejected policies and any disagreement visible.
- Tetragon 1.7.1 uses the existing E78 chart with pinned images, one temporary operator and the two workers. Its namespace and label-scoped observation policy posts telemetry for the public marker only. It remains in place across recreation. Check the policy's identity and enabled state around the read. Count matching file events separately by Pod UID and container ID. RuntimeGuard remains installed without issuing any study placement during this series. The tools' policy indicators have different semantics. Signed RuntimeGuard linkage is inapplicable to Tetragon.
- No calibration is repeated on account of an unfavorable policy verdict. Retain all attempts. Repeat technical collection failures in a fresh namespace after cleanup. Report all complete pairs and distinguish any instrument outage from a contrary observation.

## Operations

Reserve the pilot, control plane, A and B exclusively under the D1 ledger, with a 90 minute reservation including 20 minutes for closure. Record the private pilot's QCPU exchanges before, during and after each batch, at admission and at closure. Verify the baseline and remove temporary resources before deallocation. Preserve public measurement records and publish Git checkpoints. Keep credentials and the encrypted placement archive separate.
