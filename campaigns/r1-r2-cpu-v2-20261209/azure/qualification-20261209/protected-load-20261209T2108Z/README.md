# Azure protected workload pilot

Tetragon 1.7.1 and corrected RuntimeGuard ran in isolated conditions on `runtimeguard-worker-a` with kernel `6.8.0-1064-azure`. The ten Pods used the same workload OCI image, executable, mixed cycle, file fixture and private TCP listener as the [reference condition](../reference-load-20261209T1945Z/). Each Pod offered nine operations per second. Each condition used 60 s of stabilization and 180 s of measurement. [Image input](qualification/reference-image.json), [Tetragon manifest](tetragon-rendered.yaml.gz), [effective RuntimeGuard image](qualification/runtimeguard/transition-image-running.json).

| Condition | Completed within 180 s | Scheduled | Operations/s | Errors | TCP accepts across both phases and positive control | Summed workload process CPU (s) |
|---|---:|---:|---:|---:|---:|---:|
| reference | 16200 | 16200 | 90.0 | 0 | 7201 | 7.412757 |
| tetragon | 16200 | 16200 | 90.0 | 0 | 7201 | 5.748494 |
| runtimeguard | 16200 | 16200 | 90.0 | 0 | 7201 | 5.516386 |

The CPU column sums `getrusage` CPU for the ten workload processes and their waited children. The pilot also recorded the workload cgroups' memory and throttling counters. The four-VM CPU cost and operator, verification and API publication costs require their own aligned counters. The CSV also gives the median, 95th and 99th percentiles for completed three-operation batches, with inclusive linear interpolation. Batch durations cover exec, file read and TCP connect, including workload journal overhead between operations. Each condition contributes one descriptive pilot window and zero formal repetitions. [Summary CSV](candidate-load.csv), [Tetragon throughput](tetragon-throughput.pdf), [RuntimeGuard throughput](runtimeguard-throughput.pdf).

The retained Tetragon journal matched the UIDs and runtime container identifiers of 10 workload Pods. It contained 5,871 exec LSM events, 5,752 connect LSM events and 0 file-open LSM events. The export's rotation and the fixture selector limit interpretation. Successful reads returned the expected bytes and digest in the independent workload replay. [Selector](qualification/tetragon/comparison-tetragon-policy.json), [compressed journal](qualification/tetragon/comparison-tetragon-events.jsonl.gz).

The signed RuntimeGuard policies reached all ten workload cgroups before the shared start. The workload groups used the same effective permission scope. The pilot therefore leaves the functional matrix's distinct-role permissions and mixed restrictions open. The verifier accepted 105 receipt observations and rejected 0; 10 of the ten Pods had an accepted receipt. 86 receipts carried the measured workload cgroup, 19 carried another cgroup in the same applied Pod policy and 0 had unconfirmed cgroup membership. The policy observation used for this check preceded the evidence receipt on the pilot VM. The replay recorded 0 sequence or chain gaps. RuntimeGuard signs one applied cgroup ID and aggregates behavior counters across the applied cgroups. The receipt counts cover the captured watch interval and may include repeated observations of a signed sequence. [Applied policies](qualification/runtimeguard/comparison-runtimeguard-applied.json), [watch journals](qualification/runtimeguard/), [per-Pod appraisals](runtimeguard-appraisals/), [protection replay](protection-observations.json), [agent implementation](../../../../../ebpf-agent/cmd/agent/main.go).

Each of the three private clock peers returned 24 exchanges before the Tetragon Pods were created. The narrowest real-time offset intervals had widths of 0.125 to 0.141 ms. The interval calculation assumes nonnegative network delays. The snapshot bounds the offsets around those exchanges and supplies no drift estimate for later revocation cycles. [Raw exchanges](private-clock-brackets.json), [replay summary](private-clock-summary.json).

The driver restored the original RuntimeGuard deployment. The scoped deallocation journal and the independent final Azure power states record all four VMs deallocated. [Session](session.json), [driver code](execution-code-commit.txt), [deallocation](deallocation.jsonl), [independent Azure check](final-power-state.json).

## Reproduction and verification

Use the [Azure setup](../../README.md), the locally retained workload and corrected-agent OCI bundles, and new restricted output directories. The driver's input checks cover archive and manifest digests. A rebuilt image can have a different digest and requires its own qualification. The execution commit and clock probe commit are recorded separately. The workload and replacement-agent source commits are in their image input files.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
q="$camp/azure/qualification-20261209"
record="$q/protected-load-20261209T2108Z"
work=$(mktemp -d)
gzip -dc "$record/tetragon-rendered.yaml.gz" > "$work/tetragon-rendered.yaml"
mkdir "$work/clock"
ln -s "$work/session" "$work/clock/runtimeguard"
python3 "$record/run-clock-probes.py" "$work/clock" "$camp/scripts/probe_private_clocks.py" &
clock_process=$!
driver_status=0
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$work/session" --archive-workers-only \
  --protected-workload-bundle "$workload_bundle" \
  --tetragon-manifest "$work/tetragon-rendered.yaml" \
  --transition-agent-bundle "$corrected_agent_bundle" || driver_status=$?
wait "$clock_process"
test "$driver_status" -eq 0
az vm list -d --subscription FHIR --resource-group rg-runtimeguard-r1r2-cpu-v2-20261209 \
  --query '[].{name:name,power:powerState,size:hardwareProfile.vmSize}' --only-show-errors -o json
```

The driver invokes scoped deallocation on completion, failure and handled interruptions. Check the independent Azure inventory after each attempt. The clock auxiliary watches the driver output for node qualification and records whether the load Pods had been created when the probes ran.

```sh
replay=$(mktemp -d)
for condition in tetragon runtimeguard; do
    test -f "$record/qualification/$condition/reference-summary.json" || continue
    python3 "$camp/azure/replay_reference_load.py" --record "$record" --condition "$condition" \
      --out "$replay/$condition-replay.json" --csv "$replay/$condition-throughput.csv" \
      --classes-csv "$replay/$condition-operation-classes.csv"
    cmp "$record/$condition-replay.json" "$replay/$condition-replay.json"
    cmp "$record/$condition-throughput.csv" "$replay/$condition-throughput.csv"
    python3 "$camp/scripts/plot_reference_load.py" \
      --csv "$replay/$condition-throughput.csv" --out "$replay/$condition-throughput.pdf"
done
python3 "$camp/scripts/replay_private_clocks.py" --record "$record/private-clock-brackets.json" \
  --out "$replay/private-clock-summary.json"
cmp "$record/private-clock-summary.json" "$replay/private-clock-summary.json"
python3 "$camp/azure/summarize_candidate_load.py" --reference "$q/reference-load-20261209T1945Z" \
  --protected "$record" --out "$replay/candidate-load.csv"
cmp "$record/candidate-load.csv" "$replay/candidate-load.csv"
```

For the recorded RuntimeGuard verdicts, build `operator/bin/r1r2-verify-evidence` from the revision identified with the corrected agent. Use `scripts/appraise_evidence.py` with the two watch journals, the public key and each UID in the recorded workload identity table. The clock used by this replay is the collector receipt time stored in each journal entry. Then pass the appraisal directory to `azure/replay_protection_observations.py --record "$record" --appraisals "$appraisals" --out "$replay/protection-observations.json"`. Both scripts retain the original appraisals and observed gaps.

The [projected-fixture retry](../tetragon-load-retry-20261209T2127Z/) observed the file on all ten Pods and retained the export multiplicity diagnostic.
