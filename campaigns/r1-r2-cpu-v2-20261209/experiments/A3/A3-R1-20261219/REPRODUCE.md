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
