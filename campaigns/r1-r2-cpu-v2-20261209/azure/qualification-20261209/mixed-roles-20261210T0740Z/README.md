# Direct mixed-role qualification

This pre-freeze qualification uses two concurrent benign fixture Pods on each archived-kernel worker. The two roles have opposite permissions for the same synthetic executables, fixture paths and private TCP endpoints. RuntimeGuard derives policies from signed Pod-bound decisions. Tetragon 1.7.1 applies namespaced policies to the role labels. In the positive phase both targets in each class are permitted. In the protected phase each role retains one target and the other returns `EPERM`. The exec oracle is a separate marker read. The file oracle reads and retains the actual fixture bytes or the failed read with empty output. Two independent listeners record TCP accepts and attempt markers. The per-worker overlap is measured between each role's first and last direct attempt. [Execution commit](execution-code-commit.txt), [binary hashes](binary-sha256.txt).

| Condition | Phase | Direct attempts | Expected permits verified | Expected denials verified | Worker A overlap (s) | Worker B overlap (s) |
|---|---|---:|---:|---:|---:|---:|
| tetragon | before | 24 | 24/24 | 0/0 | 2.005 | 2.009 |
| tetragon | after | 24 | 12/12 | 12/12 | 1.998 | 1.997 |
| runtimeguard | before | 24 | 24/24 | 0/0 | 2.011 | 2.009 |
| runtimeguard | after | 24 | 12/12 | 12/12 | 2.001 | 2.003 |

The tetragon TCP replay matched the independently recorded listener markers and accept counts. [Effect replay](tetragon-independent-replay.json), [raw observations](qualification/tetragon/).
The runtimeguard TCP replay matched the independently recorded listener markers and accept counts. [Effect replay](runtimeguard-independent-replay.json), [raw observations](qualification/runtimeguard/).

The RuntimeGuard proof replay reconstructed 4 live appraisals. It recovered 4 accepted and 0 rejected receipts. Accepted receipts covered 4 distinct fixture Pod UIDs. 4 appraised receipts reported `violation` as expected for runs containing denied attempts. 3 appraisals signed the workload leaf cgroup and 1 signed another cgroup. Conformance states and proof validity are preserved separately. [Proof replay](signed-appraisal-replay.json), [proof journals](qualification/runtimeguard/).

Azure independently returned all four campaign VMs as deallocated. [Power state](final-power-state.json), [session](session.json).

This qualification contributes zero formal repetitions. The direct cases cover the synthetic targets specified here. The remaining variants, common protocol freeze and formal coverage remain pending.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/mixed-roles-20261210T0740Z"
work=$(mktemp -d)
python3 "$camp/azure/replay_mixed_roles.py" --record "$record/qualification/tetragon" \
  --out "$work/tetragon-independent-replay.json"
cmp "$work/tetragon-independent-replay.json" "$record/tetragon-independent-replay.json"
python3 "$camp/azure/replay_mixed_roles.py" --record "$record/qualification/runtimeguard" \
  --out "$work/runtimeguard-independent-replay.json"
cmp "$work/runtimeguard-independent-replay.json" "$record/runtimeguard-independent-replay.json"
CGO_ENABLED=0 go -C operator build -trimpath -o bin/r1r2-verify-evidence ./cmd/verify-evidence
rg_raw="$record/qualification/runtimeguard"
python3 "$camp/scripts/replay_receipt_journal.py" --policy "$rg_raw/transition-policy-watch.jsonl" \
  --evidence "$rg_raw/transition-evidence-watch.jsonl" --verdicts "$rg_raw/transition-verifier.jsonl" \
  --verifier operator/bin/r1r2-verify-evidence --public-key-file "$record/transition-agent-public-key.hex" \
  --identities "$rg_raw/mixed-role-workloads.json" --out "$work/signed-appraisal-replay.json"
cmp "$work/signed-appraisal-replay.json" "$record/signed-appraisal-replay.json"
```
