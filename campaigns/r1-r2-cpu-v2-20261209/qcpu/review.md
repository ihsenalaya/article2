# QCPU local checkpoint

**Partial. No formal data collected.** The source of all seven local executables was 1da5ef67c206fa003764fdded601aa2b0839d746. The initial Git checkpoint a0b70d3181746b350d621c7f947c2bba1b8cc39a was recovered into a new checkout before the workload. The submission tag and historical experiments are unchanged.

## Findings

- Linux amd64, Go 1.27.5, envtest 1.29.0. Nine operator packages and eight agent packages passed. The two test logs distinguish packages without tests. This run excludes the separate e2e build tag.
- Docker Desktop engine 29.6.1. The three scratch images in [the image lock](images.json) were pushed and pulled by manifest digest. Only the manager and agent were started in kind. The workload fixture used BusyBox. The performance image still needs its application-specific runtime dependencies checked.
- The [archived G2 procedure](../formal/block1-direct-a1/replay/README.md) was run with the historical binary e96f452b0a9c801deb7b3e481066a770a1baf8e2d8db4587baac787fc04a589c. Six checked outputs, including summary.json, matched byte for byte. See [digests](local/frozen-replay.sha256). The new local verifier has a different build hash.
- Across all eleven RuntimeGuard records including the supplementary repeat, 48 signed revisions lacked an exact policy. Of these, 44 carry a decision ID inconsistent with the namespace/name reference and four lack that ID. The primary ten records account for 44 of the 48. The agent uses the policy name in a shared namespace and writes the specification before the status. Reusing the name across namespaces can expose the previous signed status alongside the new reference. This mechanism is consistent with the observations. No historical classification was changed.
- Two sequential 38 s collections on kind v0.31.0, Kubernetes v1.35.0, used different random names as well as different namespaces. Both the first and second scopes had 12 signed observations, 12 valid and authorized verdicts, zero missing policies and a clean close of both streams. The second raw evidence watch also contains 14 signed observations outside that policy namespace. We preserve them and exclude them from the second denominator. All 24 in-scope verdicts replayed identically with the original verification times.
- Each [local run](local/) includes the raw LIST/watch journals, verifier events, public verification key and result. Line numbers in the verdicts are one-based. Time fields ending in ns use nanoseconds. Pod identity, decision, policy generation and digest, node and cgroup are checked again during replay. The receipts are simulated. The fixture uses synthetic workload metadata and a single ephemeral lab signing key. Neither independent per-node key registration nor protection at the kernel was measured. This test does not exercise same-name recreation or prove a production fix.
- [CPU power observations](local/power.jsonl) cover the four machines. All were already deallocated. No cloud machines were started. The previous temporary login had been removed. No matching existing campaign access was established. No access settings were changed.
- [Release selection](release.py) checks campaign, size, role, region, machine identity, subscription and exclusive holder. Without the release switch it only reads state. Six offline controls cover the target set, shared leases, replacement, tags and truncated input. The read-only path was exercised against Azure. The actual shutdown path, shared lock protocol across orchestrators and recovery from interruption require a controlled CPU pilot.
- Windows Git authentication failed and WSL GitHub CLI succeeded. The WSL registry login was declined and the existing desktop registry session succeeded. The multi-platform fixture import failed on missing non-amd64 content. Importing the selected linux/amd64 platform resolved it. A non-UTF-8 Azure profile field caused the first read-only query to fail. The narrowed query now selects only required metadata.

## Offline verification

From the repository root in Linux, using a fresh checkout of the published SHA and the recorded toolchain, run

```bash
set -eu
C=campaigns/r1-r2-cpu-v2-20261209
Q=$C/qcpu
D=$(mktemp -d)
(cd "$Q" && sha256sum --quiet -c SHA256SUMS)
bash "$Q/build.sh" "$D"
(cd "$D" && sha256sum --quiet -c "$OLDPWD/$Q/local/binaries.sha256")
python3 -B "$Q/test_controls.py"
python3 -B "$Q/replay.py" "$D/images/verify-evidence" > "$D/replayed.json"
cmp "$D/replayed.json" "$Q/local/replay.json"
(cd "$C/formal/block1-direct-a1/analysis" && sha256sum --quiet -c "$OLDPWD/$Q/local/frozen-replay.sha256")
```

The last step compares the checked outputs with the archive. Repeating the original full G2 consolidation additionally requires the historical verifier and full Git history. Rebuilding Go binaries may require a populated module cache or access to the module proxy.

## Lab procedure and remaining gates

For an independent live check use a fresh, isolated kind cluster named rg-qcpu-1da5ef6 with a control plane and one worker. Set KUBECONFIG to its own private file. The node image index was kindest/node@sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661. Build with package.sh using the directory produced above and load the three image tags into kind. Import the pinned BusyBox fixture to the worker with the tag busybox:qcpu-1da5ef6 on linux/amd64. Run python3 -B "$Q/kind_smoke.py" "$D" "$D/attempt-1" once. The existing lab templates are inputs to this check. Remove only the new kind cluster after exporting its results. Do not copy its kubeconfig or private keys into Git.

The isolated local lab has been removed. A second checkpoint uses a single-writer script with a sealed commit, pending marker and remote SHA confirmation. The short qualification does not establish unattended hourly publication. Before any formal run, qualify the persistent schedule, independent witnesses, private clock bounds, authenticated per-node verification, delivery by digest on Azure, host checks, targeted shutdown and recovery. No version freeze, formal repetition, external review or authorization for another experiment is implied.
