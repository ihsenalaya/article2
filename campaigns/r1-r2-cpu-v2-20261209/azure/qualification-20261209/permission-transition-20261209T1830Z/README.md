# Signed file permission transition under continuous reads

This Azure pilot exercised the RuntimeGuard permission withdrawal and restoration specified in [Block 2](../../protocol/roadmap-v2-original.md). One Pod on worker A repeatedly opened a disposable 34-byte file. The Pod UID and worker-side cgroup inode were recorded before the stream began. Each of the three updates used a fresh signed decision for that identity. Kubernetes reported the corresponding applied policy generation in real enforcement mode. Both workers booted `6.8.0-1064-azure`, and the control plane kept its existing `6.8.0-1074-azure` boot.

| Signed decision version | Applied policy generation | Stable attempt window | Independent read |
|---|---:|---|---|
| 1 | 2 | 11–14 | 34 expected bytes |
| 2 | 3 | 27–30 | `EPERM`, zero bytes |
| 3 | 4 | 52–55 | 34 expected bytes |

The continuous journal contains 67 attempts. Attempts 1–26 succeeded, 27–51 returned `EPERM`, and 52–67 succeeded. The largest observed interval between the end of one attempt and the start of the next was 0.41 s on the worker uptime clock. That interval describes the sampling of the test. The pilot leaves sub-interval behavior and cross-machine latency unmeasured.

The policy collector recorded applied generations 2, 3 and 4. The evidence collector received one signed revision, for generation 4. The standard verifier accepted it at the recorded receipt time with the default 15 s authorization freshness threshold. Generation 2 was already present when the policy collector listed the namespace. No signed evidence for generations 2 and 3 was observed in the journal. Both collector journals record their stop. The existing `collect-evidence` command ran on the Azure pilot VM with a 200 s collection budget and an exact name filter for `transition-permission`. The evidence watch used `aiops-system`. The policy watch used the disposable namespace named in the creation record.

The session used one Pod and one short sequence. Formal Block 2 repetitions, polling and watch revocation cycles, all-generation evidence and calibrated clock uncertainty remain outstanding.

## Replay

The [independent replay](independent-replay.json) checks the Pod and cgroup binding, applied policy generations, continuous journal, independent reads and recorded cleanup. The [watch journals](transition-policy-watch.jsonl) and [proof appraisal](transition-appraisals.jsonl) retain the collector-local receipts and verifier outcome. [Execution code commit](execution-code-commit.txt), [session](session.json), [deallocation journal](deallocation.jsonl), [final Azure power states](final-power-state.json).

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/permission-transition-20261209T1830Z"
python3 "$camp/azure/verify_permission_transition_records.py" \
  --record "$record" --out /tmp/runtimeguard-transition-replay.json

go -C operator build -o bin/r1r2-verify-evidence ./cmd/verify-evidence
python3 "$camp/scripts/appraise_evidence.py" \
  --policy "$record/transition-policy-watch.jsonl" \
  --evidence "$record/transition-evidence-watch.jsonl" \
  --public-key-file "$record/transition-agent-public-key.hex" \
  --verifier operator/bin/r1r2-verify-evidence \
  --out /tmp/runtimeguard-transition-appraisal.jsonl
```
