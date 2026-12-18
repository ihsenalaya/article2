# E10 C2 | TPM-bound lot release

Local integration, 18 December 2026. Base checkout 1363c8a95b1822a77360598b8292abd5a14a6b54 plus the local C1 package. No Azure operations. No hardware E10 observations.

## What was connected

* The Go signer uses the existing RuntimeGuard tpmtrust.Open and Sign path, including object Name and PCR-policy checks. A separate P-256 signature covers an E10 domain, the independently established session, platform evidence commitment, public recipient commitment, sealed batch digest, release nonce, lot and request counter, original T digest and evidence sequence. Only this extra signature is converted from fixed-width low-S r||s to DER. The native report and its chain are unchanged.
* The Linux host command cmd/sign reads an existing protected pin and an already published report from the agent spool. It only opens /dev/tpmrm0. It has no key creation, provisioning, arbitrary digest signing or PCR mutation operation. It requires a local trusted controller. Without a protected profile it exited with code 1 before opening the TPM.
* controller.py adapts the initial assignment code to use the intended authenticated recipient before the session challenge. The old H0 launch key cannot substitute for the new decryption identity. The grant path matches the host and external report bytes, uses the independently verified P-256 point, checks recipient possession, and unwraps the selected test key only on a grant. The controller must keep the original RuntimeGuard enforcement and independent platform checks enabled.
* broker.py uses the original pinned A11 external evidence verifier with current time. A controller-owned live check is required. The broker journals the one-time request before processing it and refuses reuse after rejection, uncertainty or restart. The receipt is bound to the exact ciphertext. Verification, approval, key release and successful classification are distinct observations. This extension handles guarded requests only. A workload cannot request a downgrade to the cost control arm.

## Results

The preliminary C2-01 smoke run is separate. C2-02 used 10 blocks, each with a ten-lot valid session, a simulated network violation at lot four and a separate simulated revocation at lot four. Each authorized batch was unwrapped, authenticated and passed to the C1 application adapter. All 160 granted batches produced ten CPU fixture outputs each. Each of the 20 fourth-lot refusals produced zero decrypted documents. Eight additional controls exercised a modified lot, invalid signature, changed report, different recipient, missing allocation, stale snapshot, incomplete report and measured-boot policy mismatch. Only the disposable lab TPM's PCR 7 was extended. The PCR policy prevented the companion signature.

The independent replay checked 248 native report signatures, including 60 intermediate reports. It also checked the 186 original signed requests for which the TPM issued a signature before any negative mutation. The incomplete-report and PCR cases did not receive a companion signature. The SQLite rows and decisions were joined one-to-one. The independent Python audit verifies the native report digests and signatures, the two AK signatures, challenge presence and the companion signatures. The separate Go verifier checked TPM certification, quoted PCR selection and key attributes during the run. The trusted AK bootstrap was local to the emulator.

The separate callback smoke test exercised release_one and consume_one with freshly generated TPM signatures. The fourth lot reached the classifier ten times in the authorized condition and zero times after either simulated adverse event. This adapter test and C1 are excluded from C2-02 counts.

## Limits

The TPM commands used swtpm 0.7.1. The runtime binary for the Linux host and the test harness are separate builds. The lab uses an isolated Unix socket, an emulator-issued AK and a disposable PCR-bound T key. The lab emitter produces the native schema with synthetic platform, D/P, Pod, assignment, network event, controller freshness and revocation inputs. Its real-mode field is a wire-format fixture. No cloud trust or hardware proof follows. The C2 classifying callback uses the pinned data and a CPU stand-in. The C2 counterfactual boolean is a diagnostic only. C1 recorded the separate no-delivery comparison. No inference latency, sustained revocation or hardware-effect claim follows from this rehearsal.

The existing H0 VM remains unchanged. On the authorized bench, the trusted prelaunch relay must carry a fresh recipient from the protected workload, deliver it before challenge construction, and supply independently checked assignment, platform, active-D, derive(D), enforcement, current tip and chain observations. The live adapter must be connected to these actual services over authenticated private transport. The host profile is short-lived and must be obtained from the independent verifier. Do not copy lab profiles, lab binaries or fixture callbacks onto that path. The guarded broker accepts only the controller-chosen channel. Validate the real nonexportable vTPM key, NVIDIA and CPU evidence, report delivery, actual monitored denial and revocation propagation before crediting a hardware result. No E10 hardware allocation is authorized by this package.

## Reproduction

The local archive contains C1 and C2 code, summaries and checksums. Extract at the root of the base checkout. Use Python 3.12 with cryptography 50.0.2 and Go 1.25.0. From the C2 protocol directory, build on Windows PowerShell with a populated module cache.

```powershell
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
$env:GOPROXY = 'off'
$env:GOTOOLCHAIN = 'local'
go build -mod=readonly -p 1 -tags e10lab -o "$bin\lab" ./cmd/lab
go build -mod=readonly -p 1 -o "$bin\rg-sign-lot" ./cmd/sign
python -B lab.py "$bin\lab" $a11Verifier $privateCorpusCache $newPrivateRun 10
python -B audit.py $newPrivateRun
python -B test_transport.py "$bin\lab" $a11Verifier $privateCorpusCache
```

The first executable is lab-only. A new private output directory is required. The Docker Desktop image and verifier are pinned in lab.py and C1/native.py. No image is pulled. The private corpus cache must contain the pinned source.csv. The historical replay needs only the protected C2-02 records plus the source tree. No private keys, data keys, complaint text or raw attestation files are in the distribution. The run inventory records the exact binaries used. Build paths may affect Go binary hashes. The local SHA-256 manifests support integrity checking only.
