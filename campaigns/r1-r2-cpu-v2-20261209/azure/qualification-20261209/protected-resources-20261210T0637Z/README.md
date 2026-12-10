# Azure protected load with aligned guest resource collection

The protected pilot was configured for Tetragon 1.7.1 and corrected RuntimeGuard with the reference workload. The matched inputs are the OCI image, worker, 10 Pods, exec, file and TCP cycle, and durations of 60 s for stabilization and 180 s for measurement. Each completed condition used the common guest and component sampler. [Reference record](../reference-resources-20261210T0619Z/), [workload image](qualification/reference-image-inventory.json), [Tetragon chart](../tetragon-load-retry-20261209T2127Z/tetragon-rendered.yaml.gz).

| Condition | Completed in 180 s | Scheduled | Errors | TCP accepts including the positive control and stabilization |
|---|---:|---:|---:|---:|
| tetragon | 16,200 | 16,200 | 0 | 7,201 |
| runtimeguard | 16,200 | 16,200 | 0 | 7,201 |

The guest CPU counters include the component CPU. The CSV retains observed memory, elapsed time between boundary samples, and timing delays from the raw journals. The bars show one observed pilot window per condition. [Guest table](guest-resources.csv), [component table](component-resources.csv), [guest CPU figure](guest-cpu.pdf).

| Condition | Active worker CPU (s) | Second worker CPU (s) | Control-plane CPU (s) | Pilot CPU (s) |
|---|---:|---:|---:|---:|
| reference | 16.68 | 6.38 | 14.04 | 0.91 |
| tetragon | 26.08 | 6.49 | 14.05 | 0.88 |
| runtimeguard | 16.23 | 5.24 | 22.09 | 0.95 |

The second RuntimeGuard worker recorded 181 samples. The other guests recorded 182 samples each in that window. All guests supplied both boundary samples and the required component CPU counters. [RuntimeGuard resource replay](qualification/runtimeguard/node-resources.json).

The Tetragon export retained 74,298 projected-file lines for the workload identities, with 43,494 byte-distinct lines. These are export observations. The measured configuration includes the complete configured event pipeline. Its CPU includes processing of repeated observations. [Export counts](protection-observations.json), [retained events](qualification/tetragon/comparison-tetragon-events.jsonl.gz).

At a 1 ms timestamp margin, the temporal analysis associated 74,297 lines with 7,200 of 7,200 timed read windows. 1,451 windows carried multiple export records. The temporal association concerns the exported timestamps and does not identify separate syscalls. [Attribution replay](tetragon-file-attribution.json), [attempts](tetragon-file-attribution-attempts.csv).

RuntimeGuard evidence replay found 100 accepted and 20 rejected receipt observations for 10 recorded workload identities. In each rejected receipt the authorization was revoked and the last synchronization was 35–65 s old against the 15 s threshold. The authorization freshness check was the sole failing verifier check. The cgroup counts include both verdicts. It confirmed 60 exact workload cgroup references and 60 references to another applied cgroup of the same Pod. Unconfirmed cgroup references numbered 0. The signed decisions use a session-specific scheduler public key and a dedicated TOFU pin path. Agent-side signature and binding verification remained active. The guest resource pilot uses separately metered policy and evidence receipt collectors. Cryptographic receipt appraisal used the recorded receipt times offline and is outside the Azure guest totals. [Appraisals](runtimeguard-appraisals/), [trust profile](qualification/runtimeguard/comparison-campaign-trust-profile.json), [complete watch journals](collector-recovery/).

After both workloads and their resource windows finished, the driver's collector cleanup attempted to use PID files. The two collectors ran as systemd services. The driver exited with status 1 when the captured journals lacked terminal records. The two campaign services were stopped explicitly and their complete journals retrieved from systemd. Verification confirmed that each file extended its original byte-for-byte prefix and ended with `COLLECTION_STOPPED`. The recovered files preserve 129 policy and 182 evidence records. The original truncated files are retained beside the workload records. [Driver report](driver-error.txt), [original records](qualification/runtimeguard/), [recovery](collector-recovery/), [source fix](collector-recovery/cleanup-fix-code-commit.txt).

The originally deployed RuntimeGuard manifests were reapplied and the temporary trust configuration removed. The original trust anchor and worker pin files retained their checksums. [Trust verification](qualification/runtimeguard/comparison-original-trust-retained.json).
An independent Azure inventory returned all four named campaign VMs as deallocated. [Session](session.json), [power state](final-power-state.json), [execution commit](execution-code-commit.txt).

The initial campaign inventory began at 06:38:00 UTC. Azure requests to deallocate the four machines were issued from 06:58:14 to 06:58:21 UTC. The final deallocation status check completed at 06:59:52 UTC. This interval bounds the session activity and includes startup and shutdown verification. The four OS disks and four public IP resources were retained with the topology for reproducible resumption and can continue to incur charges. [Startup inventory](start-inventory.jsonl), [deallocation journal](deallocation.jsonl), [retained resources](retained-resources.json).

The Cost Management query returned HTTP 429 on retry. Actual billed amounts for the session were unavailable when the archive was produced. [Cost query](billing-query.json).

These records contribute zero repetitions to the formal paired comparison. They describe the recorded configurations and the controlled synthetic workload.

## Reproduce the descriptive resource tables

In the guest CSV, `cpu_active_seconds` is the summed increase in active guest CPU counters across logical CPUs. `actual_boundary_seconds` is the observed time between the two samples used for that difference. `samples` includes boundary and interior samples, `min_observed_mem_available_bytes` reports the minimum observed guest memory available, and delay fields describe collection timing in nanoseconds. `source` is relative to the qualification directory. The component CSV joins guest rows by `condition` and `node_role`. Each row identifies the component and its observed cgroup, with accumulated CPU in microseconds, change in throttle count and the maximum sampled `memory.current` in bytes. Multi-level cgroup totals overlap. A count of memory samples specifies the observation coverage.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
q="$camp/azure/qualification-20261209"
record="$q/protected-resources-20261210T0637Z"
work=$(mktemp -d)
python3 "$camp/azure/summarize_resource_pilots.py" --reference "$q/reference-resources-20261210T0619Z" \
  --protected "$record" --guest-csv "$work/guests.csv" --component-csv "$work/components.csv"
cmp "$record/guest-resources.csv" "$work/guests.csv"
cmp "$record/component-resources.csv" "$work/components.csv"
python3 "$camp/azure/plot_resource_pilot_cpu.py" --csv "$work/guests.csv" --out "$work/guest-cpu.pdf"
```

## Replay the workloads and observation counts

Run the following commands in the repository after setting `camp`, `record` and `work` as above. The workload replay reads the client and listener journals. The observation replay joins the complete watches and recorded verifier output with the workload identities.

```sh
for condition in tetragon runtimeguard; do
  python3 "$camp/azure/replay_reference_load.py" --record "$record" --condition "$condition" \
    --out "$work/$condition-replay.json" --csv "$work/$condition-throughput.csv" \
    --classes-csv "$work/$condition-operation-classes.csv"
  cmp "$record/$condition-replay.json" "$work/$condition-replay.json"
done
python3 "$camp/azure/replay_protection_observations.py" --record "$record" --export-multiplicity \
  --runtimeguard-watches "$record/collector-recovery" --appraisals "$record/runtimeguard-appraisals" \
  --out "$work/protection-observations.json"
cmp "$record/protection-observations.json" "$work/protection-observations.json"
python3 "$camp/azure/replay_tetragon_fixture_attribution.py" --record "$record" \
  --out "$work/tetragon-file-attribution.json" --attempts-csv "$work/tetragon-file-attribution-attempts.csv"
cmp "$record/tetragon-file-attribution.json" "$work/tetragon-file-attribution.json"
```

The protected session entry point is `azure/reference_resources_session.py --protected-signer`, with that option pointing to an authorized laboratory signer's private input. It accepts `--access-key`, `--known-hosts` and `--private-out` for the scoped Azure topology. The checked-in execution commit identifies the code used in this session. The source fix records the corrected collector cleanup for a future run. The signed evidence can be appraised again with `scripts/appraise_evidence.py`, the complete recovered watches, the published agent public key and the Pod UIDs recorded in `qualification/runtimeguard/reference-workload-identities.json`.
