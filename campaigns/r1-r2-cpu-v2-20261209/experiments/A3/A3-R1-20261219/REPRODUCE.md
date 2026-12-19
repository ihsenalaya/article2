# A3 · Reproducing the latency analysis

For an offline replay obtain the A3 directory from the frozen GitHub commit in the handoff. Use Python 3.12.14 with ReportLab 4.4.9 and its bundled Vera fonts. Preserve all original bytes. The target directory must be absent. The replay has no cloud dependency.

```sh
git -c core.longpaths=true -c core.autocrlf=false clone --no-checkout --depth=1 --filter=blob:none --single-branch --branch codex/a3-20261219 https://github.com/ihsenalaya/article2.git a3-review
cd a3-review
EXP=campaigns/r1-r2-cpu-v2-20261209/experiments/A3/A3-R1-20261219
git fetch --depth=1 origin "$REVISION"
git sparse-checkout set --no-cone "/$EXP/"
git -c core.longpaths=true -c core.autocrlf=false checkout --detach "$REVISION"
cd "$EXP"
python -B plan.py
python -B history.py
python -B -m unittest discover -s . -q
python -B integrity.py
python -B bundle.py ../a3-replay
python -B integrity.py ../a3-replay
```

Set REVISION to the full commit hash before executing these commands. On Windows one test of directory-relative opens is Linux-specific. Run `python3 -B -m unittest -q test_linkage` on Linux as well. The index covers measurement archives, source files, tables and figures. It excludes itself and dated publication markers. The publication log ends immediately before the final freeze.

## Launcher build

The [build record](build.json) identifies the measured executable, source and OCI image. [This source revision](https://github.com/ihsenalaya/article2/tree/faf5886d3e02e253323d99ceb4e2c3cd056faa4c/operator) supplies the Go module, API types and original tests. Compare the [instrumented main](launcher/main.go) with the original launcher. The added observations timestamp entry into main and the first check, count requests and errors, and identify the binding read at release. The poll interval comes from the [Pod specification](pilot.py).

With the base revision checked out at BASE and the A3 directory at STUDY, use Go 1.27.5 on Linux amd64. Use a fresh copy for the build. The dependency cache must contain the pinned modules when building offline.

```sh
mkdir a3-rebuild && cd a3-rebuild
git -C "$BASE" archive faf5886d3e02e253323d99ceb4e2c3cd056faa4c operator/api operator/go.mod operator/go.sum operator/cmd/runtime-guard-launcher | tar xf -
cp "$STUDY/launcher/main.go" operator/cmd/runtime-guard-launcher/main.go
cd operator
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o ../runtime-guard-launcher ./cmd/runtime-guard-launcher
go test -mod=readonly ./cmd/runtime-guard-launcher
cd ..
python -B "$STUDY/package_launcher.py" runtime-guard-launcher launcher.tar build.json
cmp build.json "$STUDY/build.json"
```

The [supervisor](power.py) checks the private ledger and owns the exclusive reservation. The [controller](run.py) uses the private pilot and verifies each closed archive before deleting a valid wave. Reproducing the analysis requires no deployment credentials. The original signed placement authorizations remain encrypted in the controlled laboratory. The public evidence includes per-UID authorization digests and observed policy and launcher fields. This study measures cooperative release timing and does not attest the complete signing pipeline.

## Reading the result files

The replay writes 16 files. The [analysis guide](FIGURE.md) lists seven of them. The other nine are listed below. UTF-8 CSV files have header rows. An empty field denotes an unavailable or inapplicable value. Integer suffixes `_ns` denote nanoseconds. The booking and archive UTC fields are Unix seconds. The selected attempt for each slot can be identified by joining on `attempt` across the tables.

| File | Unit and use |
| --- | --- |
| [archives.csv](results/archives.csv) | One row per attempt, with raw archive path relative to the A3 directory, digest, exclusion, cleanup and retry link |
| [reservations.csv](results/reservations.csv) | One row per reservation, with elapsed seconds, CPU restoration, release, hourly rate and compute estimate in USD |
| [times.csv](results/times.csv) | One row per accepted pilot or primary UID, including the worker intervals and log evidence. Select `phase=primary` for the main study. The three pilot timestamp fields are in the pilot domain. |
| [clocks.csv](results/clocks.csv) | Three bursts per accepted attempt. The selected exchange bounds the offset in ns. Raw burst files also remain in excluded archives. |
| [observation.csv](results/observation.csv) | One row per attempt, with creation and API retrieval counts. The query fields describe the launcher's policy queries. |
| [cooperative.csv](results/cooperative.csv) | One row per retained historical A1 or A2 UID or selected new A3 UID. The source and experiment columns distinguish the campaigns. |
| [superseded.csv](results/superseded.csv) | Each Pod of a replaced primary wave. The release JSON and later policy snapshot remain distinct. All derived margins use the former. |
| [sensitivity.csv](results/sensitivity.csv) | The four post-acquisition populations defined in the [acquisition log](ACQUISITION.md), with a separate row for each concurrency |
| [closure.json](results/closure.json) | Main counts, pilot and exclusion accounting, cooperative totals and costs |

The raw archives contain the pilot event stream, lifecycle trace, runtime log observations, policy and workload snapshots, clock samples and request plan. Per-attempt manifest files index their contents. The [offline replay](bundle.py) first computes the retained tables, then invokes [supplement.py](supplement.py) and [sensitivity.py](sensitivity.py) for the discarded waves. The historical verifier separately checks seven archived inputs and ten generated files. The [publication log](publication.csv) records the verified pushes through the penultimate commit. The [digest list](SHA256SUMS) covers the artifacts at the freeze.
