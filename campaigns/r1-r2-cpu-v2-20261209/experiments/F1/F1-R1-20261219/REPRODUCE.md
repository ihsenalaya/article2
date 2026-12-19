# F1 | Reproduce the archived measurements

The public replay requires Git, Python 3.12.14 and ReportLab 4.4.9 with its Vera fonts. It does not require Azure, Kubernetes, access to a cluster, or any secret key. The historical source files used in the comparison are part of the archive. Set the shell variable `REVISION` to the full commit hash given in the handoff. Run this in a fresh directory with an absent replay target.

```sh
git -c core.longpaths=true -c core.autocrlf=false clone --no-checkout --depth=1 --filter=blob:none --single-branch --branch codex/f1-20261219 https://github.com/ihsenalaya/article2.git f1-review
cd f1-review
EXP=campaigns/r1-r2-cpu-v2-20261209/experiments/F1/F1-R1-20261219
git fetch --depth=1 origin "$REVISION"
git sparse-checkout set --no-cone "/$EXP/"
git -c core.longpaths=true -c core.autocrlf=false checkout --detach "$REVISION"
cd "$EXP"
python -B plan.py
python -B history.py
python -B -m unittest discover -s . -q
python -B integrity.py
python -B bundle.py ../f1-replay
python -B integrity.py ../f1-replay
```

[Integrity verification](integrity.py) checks SHA-256 digests and compares every regenerated result byte for byte. The digest manifest excludes itself and dated publication markers. The publication log records confirmations up to the commit immediately preceding the frozen package. The package commit is its own final confirmation.

## Reconstruct an acquisition

1. [plan.py](plan.py) reproduces the 30 permutations with Python's seeded shuffle. Each line in [roster.csv](roster.csv) fixes the generator variant and observer state. [history.py](history.py) separately checks the four archived inputs and replay tables.
2. [power.py](power.py) supervises the three-VM reservation and [run.py](run.py) is the private pilot and worker controller. The acquisition commands in the configured lab were `python -B power.py check` and `python -Bu power.py solo 10800`. The latter requires a separate authorized lease, private configuration, a signing-in identity for Azure CLI and an exclusive ledger. The public reproduction uses neither command. The controller archives a block, reopens it and qualifies the observations before continuing. [ACQUISITION.md](ACQUISITION.md) records startup and acquisition deviations.
3. [archives.csv](results/archives.csv) maps attempt IDs to sealed gzip-compressed tar files. The manifest beside each archive lists its members and digests. The replay verifies the complete manifest before using any associated result. The JSON files preserve the original numeric inputs. Retain the stdout, stderr and entry, exit and removal records together. The raw ring record is 296 bytes in the little-endian layout from [common.h](observer/bpf/common.h). [verify.py](verify.py) checks the workload identity, program-to-map relationships, configurations, process attribution, ring counts, clocks and the return to baseline. [timing.py](timing.py) replays each set of private probes. No host-to-host elapsed time enters the estimators.
4. [bundle.py](bundle.py) checks reservations, chronology, calibration, unique blocks and the retry chain and reconstructs the [analysis](f1_analysis.py). For the primary series use trials.csv. Filter the other tables by phase. Pilot and diagnostic are checks, primary is the randomized study and profile is separate instrumentation after the primary series. The [statistical and figure notes](FIGURE.md) describe block resampling and rendering.

## Binary provenance

The [build manifest](build.json) identifies the measured Linux amd64 executable pair, the two embedded eBPF objects, the source files and the roster. Compilation used Go 1.27.5 with CGO disabled and trimmed paths. The observer uses github.com/cilium/ebpf v0.22.0 and golang.org/x/sys v0.43.0. Clang 15.0.7 targeted bpfel on x86. The Ubuntu 22.04 packages for clang-15, libclang-common-15-dev and libclang-cpp15 were 1:15.0.7-0ubuntu0.22.04.3 and libbpf-dev was 1:0.5.0-1ubuntu22.04.2. The package root was extracted locally, with host system headers. The optional TOOL_ROOT points to that directory. The kernel tracepoint type uses CO-RE field relocation. Compiler and header changes can affect binary digests. The replay of actual recorded data is separate from rebuilding the binaries.

```sh
bash build.sh "$PWD/../f1-build"
```

[The benchmark source](observer/bpf/agent.bpf.c) retains the [RuntimeGuard audit logic](https://github.com/ihsenalaya/article2/blob/715b1af9351d11da9dd026a8d4e497fc32571cc5/ebpf-agent/bpf/agent.bpf.c) for bounded path reads, hashing, rule lookups, decisions and ring submission. The standalone object contains only audit tracepoints. The execution hook uses a dedicated configuration table, so the file and connect hooks see a genuine lookup miss in C1. An explicit compiler input preserves the computed decision even when the condition omits emission. The separate table has the same capacity and layout. C3 includes the emission-selection branch, so this is a controlled reproduction of the audit path. It does not claim binary identity to the submitted kernel program. The existing node agent remains installed. The private observer consumes its own events and contributes no decisions to production maps. See [the generator](generator/GENERATOR.md) and [the loader](observer/main.go).
