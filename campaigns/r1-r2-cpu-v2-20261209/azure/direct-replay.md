# Replay of amended Block 1

Use the Git repository containing the frozen commit and its direct verifier binary. The collector stores each condition in a new directory under qualification/trial-NN/. The ten scheduled pairs are the units of replication. Within each arm, the four Pods place the two roles on each worker. The positive and protected phases each contribute six attempts per Pod. A full series has 960 attempts. Cells sharing a Pod or pair are repeated observations from that unit.

Run from the root of article2, using a fresh analysis directory.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
python3 "$camp/azure/analyze_direct_repetitions.py" --record "$session/qualification" --out "$analysis"
```

The program checks the direct release against the frozen Git commit, binary hashes and scheduled condition order. The status for each pair includes the two tool arms, fresh Pod identities, role overlap and image agreement. Evidence coverage is reported separately. An unexpected protected result remains a measured outcome. A report can return exit code 0 with unexpected protected outcomes; check the matched counts. Exit 2 indicates outstanding interpretable pairs or gaps in signed proof coverage. Preserve each launch and its full raw directory when a later session retries a pair.

The interpreter reads the fixture identities, Pod and cgroup observations, both phases' probe and effect files, role policies, listener journals and the condition status. Cryptographic replay additionally uses the protected evidence and policy watch journals, live verdicts, the public agent key and the verifier. Receipt line numbers are one-based. The signature covers a Pod-policy interval. A receipt can name a different member of the applied cgroup set than the workload leaf. Conformance and cryptographic validity are separate output columns.

The output includes the following files whenever the corresponding observations exist.

| File | Denominator and interpretation |
|---|---|
| summary.json | All ten scheduled pairs; raw presence, verified release, arm and pair interpretability, observation discrepancies, per-worker overlap, listener and per-Pod receipt coverage. Missing counts remain null. |
| attempts.csv | One reconstructed syscall attempt with Pod UID, worker, role, time, return, independently observed effect, expected outcome and source paths relative to its trial directory. File effects use the separate read; exec effects use the marker file; TCP effects use unique received markers. Unexpected or untagged accepts also appear in the listener summary. |
| outcomes.csv | Returns, observed effects and matches by trial, worker, role, operation, tool, expected permission and phase. All measurements include their number of attempts. |
| receipts.csv | One live verdict reappraised at its recorded verification time, with policy binding and leaf cgroup match. A valid signature can accompany a recorded violation. |
| partial-attempts.csv | Recoverable raw attempts from arms whose full effect or setup observations could not be reconstructed. |
| report.md | Descriptive counts for each direct operation and tool. The scope is restricted to the direct targets used in this experiment. |

The historical mixed-role pilot can exercise the same replay logic with its archive layout. The output is labelled historical pilot replay.

```sh
pilot="$camp/azure/qualification-20261209/mixed-roles-20261210T0740Z"
python3 "$camp/azure/analyze_direct_repetitions.py" --record "$pilot/qualification" \
    --pilot-key "$pilot/transition-agent-public-key.hex" --out "$pilot_analysis"
```
