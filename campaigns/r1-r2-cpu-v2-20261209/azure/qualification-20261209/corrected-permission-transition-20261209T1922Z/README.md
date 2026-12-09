# Corrected agent permission transition on Azure

The Azure pilot repeated the original three signed file permission decisions with the corrected agent image. Each worker imported the same manifest that was validated on kind. Kubernetes reported the agent ready on both workers, and the external replay verified image identity independently. Both workers booted `6.8.0-1064-azure`. The control plane retained its boot on `6.8.0-1074-azure`. [Kind validation](../../local/corrected-agent-kind-20261209T1914Z/README.md), [image input](agent-image-input.json), [running agents](qualification/transition-image-running.json).

| Decision version | Applied generation | Stable attempts | Independent read | Proof sequence | Verdict at receipt |
|---|---|---|---|---|---|
| 1 | 2 | 14–17 | 34 expected bytes | 1 | Accepted |
| 2 | 3 | 66–69 | EPERM, zero bytes | 2 | Accepted |
| 3 | 4 | 128–131 | 34 expected bytes | 3 | Accepted |

The same Pod recorded 200 attempts, including 138 successful opens and 62 refusals. The largest observed gap between the end of one attempt and the start of the next was 0.41 s on the worker uptime clock. These samples characterize one permission sequence. Cross-machine latency and sub-interval behavior remain unmeasured.

The standard verifier accepted 3 of the three generation-specific receipts at their recorded receipt times, with the original 15 s authorization freshness threshold. Both API journals closed, and the scoped appraisal recorded no journal or evidence-chain gaps. The watcher recorded 2 observation(s) carrying a previous Pod's revocation timestamp. Of the three selected receipts for the current Pod, 0 carried a revocation timestamp. [API evidence journal](transition-evidence-watch.jsonl), [verifier appraisals](transition-appraisals.jsonl).

The pilot restored the previous deployment settings after exporting the records. An independent Azure query confirmed all four VM deallocations. The dedicated group remains available for later campaign work. [Execution code commit](execution-code-commit.txt), [session](session.json), [deallocation journal](deallocation.jsonl), [Azure power states](final-power-state.json).

The formal polling and watch revocation cycles, clock uncertainty, full pilot workload calibration and measured repetitions remain outstanding. [Original protocol](../../protocol/roadmap-v2-original.md), [formal status](../../formal/STATUS.md).

The accepted proof for decision 1 reported conforming observations. The proofs for decisions 2 and 3 remained cryptographically valid and reported authorized state with violations in their accumulated counters. The independent read under decision 3 succeeded. A valid proof and current permission restoration can coexist with earlier denied attempts in the recorded counters.

The trace shows each read on the worker uptime axis. The shaded intervals mark four consecutive stable observations for each applied policy. [SVG](permission-transition.svg), [PDF](permission-transition.pdf).

Twelve SSH clock brackets were captured before the fixture was created. All four Azure machines reported synchronized NTP. The shortest bracket widths per host were between 1.26 and 2.22 seconds. The WSL coordinator's observed realtime and monotonic intervals differed by up to 77.2 ms across the samples. These brackets do not establish clock uncertainty for formal cross-machine latency. [Raw clock precheck](clock-precheck.json), [collection script](clock-precheck.py).

## Replay

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/corrected-permission-transition-20261209T1922Z"
pod_uid=$(jq -r '.permission_transition.pod.uid' "$record/session.json")
go -C operator build -o bin/r1r2-verify-evidence ./cmd/verify-evidence
python3 "$camp/scripts/appraise_evidence.py" \
  --policy "$record/transition-policy-watch.jsonl" \
  --evidence "$record/transition-evidence-watch.jsonl" \
  --public-key-file "$record/transition-agent-public-key.hex" \
  --verifier operator/bin/r1r2-verify-evidence --pod-uid "$pod_uid" \
  --out /tmp/runtimeguard-corrected-proof-appraisal.jsonl
cmp "$record/transition-appraisals.jsonl" /tmp/runtimeguard-corrected-proof-appraisal.jsonl
python3 "$camp/azure/verify_permission_transition_records.py" \
  --record "$record" --out /tmp/runtimeguard-corrected-proof-replay.json
python3 "$camp/scripts/plot_permission_transition.py" \
  --record "$record" --out /tmp/runtimeguard-permission-transition.pdf
```
