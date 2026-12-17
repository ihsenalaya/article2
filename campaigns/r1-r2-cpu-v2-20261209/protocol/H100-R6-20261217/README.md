# H100 R6 · Linux CPU rehearsal with OpenBao and OPA

The [recorded run](evidence/rehearsal.json) used a fresh source extraction based on fe91eaed146a47a9c568900f02b4007b65ae8cf8 and the R6 code listed in SHA256SUMS. No live hardware, Azure API, Docker daemon or Kubernetes installation was used.

- All 18 selected Linux agent tests passed. The kernel guest and TPM emulator tests were outside this selection.
- OPA 1.23.3 accepted the two pinned fixtures and rejected 12 changes. A real OpenBao 2.7.3 service with disposable in-memory storage signed both D payloads using Ed25519 over a private Unix socket. The restricted token was denied rotation and export. The Go adapter rejected six changes to the key, version or payload.
- Native operator, worker and verifier overlays used those signed decisions with fake Kubernetes clients. All 34 GPU assignment cases passed against simulated maps. The two software-signed T reports had valid signatures and opposite compliance outcomes.
- The unprivileged process test checked peer identity, fresh signatures, two linked responses and durable nonce consumption. The positive CPU marker followed confirmation on one Linux monotonic clock. Eight negative cases ended with code 75 and no marker. No physical device or kernel denial is implied. Hardware flags and allocation records were synthetic. The host hook's production root-credential requirement was not exercised.
- An independent guardian stopped only its own disposable child in seven cases, including controller death, inactivity, timeout and a temporary provider failure. The cloud adapter and instance state were simulated.

## Reproduce

Use the repository root, a cached Go 1.25 toolchain and dependencies, Python 3.12 for the cross-build and unprivileged Linux amd64 with Python 3.10 and cryptography 48.0.1 for execution. The assets directory must contain the two pinned public executables or archives named in the recorded service hashes. Use fresh private output paths. The original cross-build ran on Windows and the Linux commands ran in WSL using the corresponding mounted paths.

~~~sh
u=campaigns/r1-r2-cpu-v2-20261209/protocol/H100-R6-20261217
python3.12 -B "$u/build.py" "$PRIVATE/bin6"
python3 -B "$u/rehearse.py" --assets "$ASSETS" --bin "$PRIVATE/bin6" --out "$PRIVATE/replay.json"
~~~

The comparison retains test names, verdicts, exit codes, retries and markers. Raw clock readings, durations and build metadata can differ. The measurements count as zero H0 and zero E10 trials. The four complete weights, installed stack, actual K3s runtime integration and independent cloud deallocation remain unverified.
