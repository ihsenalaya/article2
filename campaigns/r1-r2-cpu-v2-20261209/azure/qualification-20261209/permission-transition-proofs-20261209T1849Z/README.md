# Interrupted per-generation evidence pilot

This run repeated the [signed file permission pilot](../permission-transition-20261209T1830Z/README.md) with a collector active before the first decision. It used the existing Azure image, worker kernel and agent settings. The first signed decision permitted reads. The continuous journal recorded 167 successful attempts and an independent read returned the expected 34 bytes.

The initial receipt gate compared the evidence cgroup against the container cgroup only. The agent reported the Pod parent cgroup. The applied policy listed both. The gate timed out during the first decision, so withdrawal and restoration were never submitted in this run.

The external verifier independently rejected two signed receipts for the first generation because the reconstructed payload digest differed from the signed digest. Both receipts carried the current Pod UID and an authorized state, together with the previous Pod's revocation timestamp. The evidence object already existed under the reused decision name. The API watch retains the old object and subsequent signed statuses. The appraisal explicitly excluded observations for the previous Pod UID.

The agent correction clears the previously published optional revocation timestamp before assigning the current value. The existing signature round-trip test was extended with a prior revoked status. Its signature check failed before the correction and passed afterwards. The full agent Go test suite passed. The receipt gate also now checks the worker-observed Pod parent and container cgroups against the applied policy.

The corrected agent has yet to complete an Azure run. This report preserves the failed appraisals and the interrupted run. It contributes zero formal repetitions. [Raw watch](transition-evidence-watch.jsonl), [verifier results](transition-appraisals.jsonl), [regression failure](regression-before.log), [agent tests after correction](go-test-agent.log), [Azure power states](final-power-state.json).

## Appraisal replay

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/permission-transition-proofs-20261209T1849Z"
pod_uid=$(jq -r '.stdout | fromjson | .uid' "$record/qualification/transition-fixture-identity.json")
go -C operator build -o bin/r1r2-verify-evidence ./cmd/verify-evidence
python3 "$camp/scripts/appraise_evidence.py" \
  --policy "$record/transition-policy-watch.jsonl" \
  --evidence "$record/transition-evidence-watch.jsonl" \
  --public-key-file "$record/transition-agent-public-key.hex" \
  --verifier operator/bin/r1r2-verify-evidence --pod-uid "$pod_uid" \
  --out /tmp/runtimeguard-proof-appraisal.jsonl
cmp "$record/transition-appraisals.jsonl" /tmp/runtimeguard-proof-appraisal.jsonl
```
