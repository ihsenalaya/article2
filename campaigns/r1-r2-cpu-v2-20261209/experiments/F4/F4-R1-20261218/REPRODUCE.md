# F4 | Independent reproduction

The measured software is [QCPU 1da5ef67](https://github.com/ihsenalaya/article2/tree/1da5ef67c206fa003764fdded601aa2b0839d746). The [preflight](preflight.json) records the replacement BusyBox-based image, executable digest and original single-operation controls. The data release is on branch `codex/f4-20261218`. Use the publication commit from the handoff for REVISION. The historical comparison uses the unmodified submission tag v1.0.0. A new clone requires read access to the repository. No Azure resource or private authorization material is needed to reproduce the measurements from the archive.

## Rebuild in a new directory

Use Git, Python 3.12.14 and cryptography 51.0.1. Start with an absent f4-review directory and preserve Git line endings. The paths in the sparse selection include only the experiment, the generator and its QCPU build records.

```sh
git -c core.autocrlf=false -c core.longpaths=true clone --no-checkout --depth=1 --filter=blob:none --single-branch --branch codex/f4-20261218 https://github.com/ihsenalaya/article2.git f4-review
cd f4-review
EXP=campaigns/r1-r2-cpu-v2-20261209/experiments/F4/F4-R1-20261218
Q=/campaigns/r1-r2-cpu-v2-20261209/qcpu
git sparse-checkout set --no-cone "/$EXP/" "$Q/images.json" "$Q/cloud/generator.txt" "$Q/cloud/Dockerfile.perf" "$Q/local/binaries.sha256" "$Q/cloud/records/*-exec.json" "/operator/cmd/perf-workload/main.go"
git -c core.autocrlf=false -c core.longpaths=true checkout --detach "$REVISION"
cd "$EXP"
python -B prefetch_history.py
python -B f4_history.py
python -B f4_preflight.py
python -B -m unittest discover -s . -q
python -B integrity.py
python -B bundle.py ../f4-replay
python -B integrity.py ../f4-replay
```

The prefetch step loads the two tagged raw archives. The later steps run offline. The preflight replays the pre-allocation checks and reports their original status. [Integrity checks](integrity.py) cover the files in SHA256SUMS, which excludes itself and dated publication markers. The second call compares the complete regenerated results tree byte for byte. Always use a new output directory.

## Entry points for review

- [Protocol](README.md), [roster](roster.csv), [calibration record](CALIBRATION.md) and [historical data](HISTORY.md) separate the requested measurements, technical exclusions, pilot cells and historical comparison.
- [run.py](run.py) drives the pilot and worker under the [supervisor](power.py). The operator ran `python -B power.py check` and `python -Bu power.py solo 10800` in the prepared laboratory. A reservation limits the duration and has an independent release path. The collector waits for calibration review. All timing operands are recorded in the pilot or worker boot domain. Windows supervisor latency and clock readings do not enter the CPU or throughput endpoints.
- Each attempt in sessions has a roster identity, result, cleanup record and compressed archive with member hashes. pilot.jsonl includes the Pod, scheduler, policy, evidence watch and verifier receipts. The worker records live in invoked.json and cleanup files, the private clock packets in clocks. The four normalized inputs under receipts contain the retained output streams and observation fields. [The join](f4_record.py) and [worker replay](f4_worker_replay.py) tie each measured row back to the raw sources. The public external verification step uses the enrolled public key. The encrypted decision batches, credentials and keys stay private. The public issuer counts record the additional local verification.
- [The assembly](f4_assemble.py) rejects missing trial positions, repeated UIDs, repeated accepted slots and unsupported exclusions. [Paired estimation](f4_compare.py) uses the three replication blocks. The [figure](FIGURE.md) rebuilds the two measured endpoints and checks the paired contrasts. [The timing guide](TIMING.md) explains the conditional event intervals and their limits.
- A negative evidence verdict, missing report in a complete watch, nonzero drop count or operation error is an observation. Loss readings cover the whole worker interval and cannot be allocated to individual commands. OFF has no report requirement. The outcomes of an excluded calibration are outside the 48-position denominator.
