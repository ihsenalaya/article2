# Azure protected load with live evidence verification

This qualification repeated the ten-Pod, 90 operations/s protected workload with the pinned worker kernel, OCI workload image and protection images. It added a metered live verifier on the pilot VM and a byte-range index for the Tetragon export. The timed load used 60 s of stabilization and 180 s of measurement. The three-condition comparison uses a previously recorded reference window. [Previous qualification](../protected-resources-20261210T0637Z/), [reference](../reference-resources-20261210T0619Z/), [execution commit](execution-code-commit.txt).

In the preceding protected qualification, comparison with the pilot VM's wall-clock boundary samples placed all 20 stale authorization rejections after measurement, 34.0–64.1 s after the end sample. Sixty receipts inside that earlier window passed at their recorded receipt time. The counts below refer to the current session. [Previous appraisal records](../protected-resources-20261210T0637Z/runtimeguard-appraisals/), [previous pilot clock samples](../protected-resources-20261210T0637Z/qualification/runtimeguard/node-journals/pilot.jsonl).

| Condition | Operations completed in 180 s | Scheduled | Operation errors | TCP accepts across both phases and the positive check |
|---|---:|---:|---:|---:|
| tetragon | 16,200 | 16,200 | 0 | 7,201 |
| runtimeguard | 16,200 | 16,200 | 0 | 7,201 |

The observed CPU totals include their attributed components. The CSVs provide the observed memory and cgroup counters at the recorded boundaries. [Guest resources](guest-resources.csv), [component resources](component-resources.csv), [CPU figure](guest-cpu.pdf).

| Condition | Active worker CPU (s) | Second worker CPU (s) | Control-plane CPU (s) | Pilot CPU (s) |
|---|---:|---:|---:|---:|
| reference | 16.68 | 6.38 | 14.04 | 0.91 |
| tetragon | 26.24 | 6.58 | 13.61 | 0.96 |
| runtimeguard | 17.06 | 5.45 | 20.34 | 1.08 |

The Tetragon export index verified all 25 retained file segments. It contained 74,027 workload fixture lines, with 45,342 byte-distinct lines. Relative to one copy per source file there were 27,118 additional occurrences inside individual files. Relative to one copy across all source files there were 1,567 further occurrences attributable to membership in more than one file. The file-level index locates those repeated records before archive concatenation. These are export observations. The represented system-call count remains unknown. [Source-file audit](tetragon-source-file-audit.json), [retained index](qualification/tetragon/comparison-tetragon-export-files.json), [timestamp association to attempts](tetragon-file-attribution.json).

The live verifier appraised 120 signed receipts. It accepted 100 and rejected 20. Across the guaranteed common measurement interval it finished 60 verifications that also started inside that interval, with 60 accepted and 0 rejected across 10 Pod UIDs. The longest observed delay from receipt to verification start was 127.32 ms. Its dedicated cgroup used 341,359 µs of CPU over the recorded resource boundaries and reached a sampled `memory.current` of 8,998,912 bytes. The cgroup includes the receipt follower and the original Go verifier subprocesses. Policy and evidence API collectors each use a separate cgroup. The verifier applies the original freshness checks at its verification start time. The replay matched each original verdict at that recorded time. The 20 rejections all failed the 15 s authorization freshness check, with synchronization ages of 20–50 s. Those verifications started 18.1–48.2 s after the conservative end of the timed window. [Verifier replay](live-verifier-replay.json), [live verdicts](qualification/runtimeguard/transition-verifier.jsonl), [public verification key](transition-agent-public-key.hex), [local binary hash](verifier-sha256.txt), [Azure binary hash](remote-verifier-sha256.txt), [tools](analysis-tool-versions.json).

The original RuntimeGuard manifests were reapplied and the original trust configuration was verified. [Original trust check](qualification/runtimeguard/comparison-original-trust-retained.json).

Azure independently returned all four campaign VMs as deallocated. [Session](session.json), [deallocation journal](deallocation.jsonl), [final power state](final-power-state.json).

The billing snapshot covers the dedicated resource group from 00:00 UTC to the query time. It returned an aggregate 0.0716096 USD pre-tax at that instant. A settled cost specific to this session remains unavailable. The four disks and four public IP resources were retained for resumption. [Billing query](billing-query.json).

These measurements contribute zero formal paired repetitions. The common functional matrix and the protocol freeze remain open.

## Regenerate the attribution and verify every live verdict

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/metered-verifier-20261210T0710Z"
work=$(mktemp -d)
CGO_ENABLED=0 go -C operator build -trimpath -o bin/r1r2-verify-evidence ./cmd/verify-evidence
python3 "$camp/azure/audit_tetragon_export.py" --record "$record" --out "$work/tetragon-source-file-audit.json"
cmp "$work/tetragon-source-file-audit.json" "$record/tetragon-source-file-audit.json"
python3 "$camp/scripts/replay_live_verifier.py" --qualification "$record/qualification/runtimeguard" \
  --verifier operator/bin/r1r2-verify-evidence --public-key-file "$record/transition-agent-public-key.hex" \
  --out "$work/live-verifier-replay.json"
cmp "$work/live-verifier-replay.json" "$record/live-verifier-replay.json"
```
