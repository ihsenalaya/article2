# HCPU-R1-20261217 | Reproducible CPU rehearsal

The entry point is [the technical review](../../review/HCPU/HCPU-R1-20261217/README.md). See the [separate hardware gates](../../review/HCPU/HCPU-R1-20261217/HARDWARE.md) before considering any H0 or E10 proposal. This package never provisions a machine or installs a driver.

## Public offline replay

From the repository root, using Python 3.12.14 with cryptography 50.0.2 available, run

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p=$c/protocol/HCPU-R1-20261217
e=$c/experiments/HCPU/HCPU-R1-20261217
python -B "$p/seal.py"
```

PowerShell equivalent

```powershell
$p = 'campaigns/r1-r2-cpu-v2-20261209/protocol/HCPU-R1-20261217'
python -B "$p/seal.py"
```

The check reads all three bounded directories, validates signatures, identities, nonce and request correspondence, batch selection, expected local controls, diagnostic failures and the paired schedule. It recomputes the four principal tables in memory and runs the negative tests. No cluster, cloud access, public network, private key or original text is needed. The seal protects local consistency. It cannot establish independent provenance or replace a signed, externally witnessed timestamp.

For optional outputs, run the following separately in an empty scratch output directory. The figure uses reportlab 4.4.9. The Go test requires Go 1.25.0 with the operator module cache already populated and the operator source tree present. It builds a temporary verifier and uses an overlay containing a single test. It leaves operator sources unchanged.

```sh
python -B "$p/figure.py" "$e" "$scratch"
python -B "$p/native.py"
(cd operator && GOPROXY=off go test -mod=readonly -p 2 -count=1 ./pkg/evidence ./cmd/verify-evidence ./cmd/collect-evidence)
```

## New local kind run

Use a fresh private working directory per run. Tested on Windows with Docker Desktop Linux containers x86-64, Docker 29.6.1 and kind 0.29.0. kubectl and curl must be available. Prestage kindest/node:v1.35.0 and python:3.10-alpine. The harness checks the exact local image IDs in lab.py before use and rejects drift. The default local endpoint is Docker Desktop on Windows or the local Unix socket on Linux. Only a loopback kind API, private kubeconfig and a new rg-hcpu-* cluster name are accepted. Use a short path outside Git. Only the assets preparation step needs public artifact downloads if the cache is absent. Keep all unredacted logs private.

```powershell
$src = (Resolve-Path 'campaigns/r1-r2-cpu-v2-20261209/protocol/HCPU-R1-20261217').Path
$lab = New-Item -ItemType Directory -Path (Join-Path $env:LOCALAPPDATA ("rg-lab-" + [guid]::NewGuid().ToString('N')))
Set-Location $lab
$env:HCPU_CLUSTER = 'rg-hcpu-' + [guid]::NewGuid().ToString('N').Substring(0,10)
python -B "$src/assets.py" assets
python -B "$src/run_kind.py" --out observations
python -B "$src/analysis.py" observations
python -B "$src/archive.py" observations public/kind
```

Use the same pinned source_check.json beside public/kind after confirming the document order. Generate distinct tables with `python -B "$src/review.py" public/kind --write`. This refuses to replace an existing file. Repeating source_check.py contacts CFPB and can observe database changes. New signatures, timing, layer metadata, Pod IDs and keys naturally differ across runs. Keep the four prior diagnostics and all new interruptions separate.

The controller reserves a new path once, checks capacity for a 30-minute local cap, starts a local watchdog after kind creation and closes its own cluster in a finally block. Both real success and an exception path were exercised. If the owner dies during a run, the process guard acts at expiry provided the local OS and Docker remain available. This is not a remote shutdown mechanism. If interrupted, inspect the existing reservation, never reissue the slot and use `python -B "$src/lab.py" close` only from that exact private working directory, with its original HCPU_CLUSTER setting and matching local ownership record. No cluster-wide cleanup command is needed.

## Private model preparation

`python -B "$src/token_check.py" assets token-check.json` uses tokenizers 0.22.1 and Jinja2 3.1.6. The check validates the pinned chat template, context lengths and single-token labels. To opt in to a full private weight cache on a host with enough free space, the separate command is `python -B "$src/assets.py" assets --weights`. The output directory must never enter source control. The local lab does not need these weights. The GPU entry points are isolated and do not install anything.

## Scope of verification

Public bytes suffice for signature replay and consistency checks. Reconstruction of authenticated decryption requires the original private run context or a new encrypted rehearsal. Transit was ephemeral. New sessions use fresh keys. The hardware-specific tooling contains candidate interfaces. It has no cloud control plane, no vendor trust anchors, no live attested KBS and no hardware authorization.
