# H0 A2 · Enrollment and protected launch components

This is a commissioning stage on the existing confidential VM. It has no authorization to run an inference or deliver an E10 key.

## Material and separation

The agent and controller manager remain the A1 images. The independent Linux control host holds the new h0-enroll and h0-assignment executables and the platform check-bundle command. To compile with Go 1.25.0 and preloaded dependencies, from the repository root run

    p="$PWD/campaigns/r1-r2-cpu-v2-20261209/protocol"
    cd "$p/HCPU-Trust-20261217/platform"
    export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOWORK=off GOPROXY=off
    export GOFLAGS="-mod=readonly -p=1 -trimpath -buildvcs=false"
    go build -ldflags="-s -w" -o "$OUT/h0-enroll" "$p/H100-activation-20261218/enroll.go"
    go build -ldflags="-s -w" -o "$OUT/h0-assignment" "$p/H100-R5-20261217/assignment.go"
    go build -ldflags="-s -w" -o "$OUT/check-bundle" ./cmd/check-bundle

OUT denotes an absolute private build directory. Do not copy the enrollment evidence or controller keys into a Git checkout. Never use a prior enrollment challenge to authorize a workload.

## CPU signature chain

The external historical_pin.py helper reconstructs a continuity reference from the protected earlier Azure guest token, authenticated signing certificates, recording timestamp and separately pinned VM identity. It checks the original signature and extracts the launch measurement, HCL attestation public key fingerprint and the SHA-256 PCR composite for indices 0, 2, 4 and 7. These are historical references, not current freshness claims. The product pin uses Microsoft's [NCCads H100 v5 processor specification](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/gpu-accelerated/nccadsh100v5-series).

The VM collector reads the [Azure HCL NV index and AK](https://learn.microsoft.com/en-us/azure/confidential-computing/guest-attestation-confidential-virtual-machines-design) and retrieves the VCEK through the guest-only [THIM interface](https://github.com/Azure/az-cgpu-onboarding/blob/main/docs/SNP-Guest-Attestation-Verification.md). The external identify step checks hardware and AK linkage before any enrollment. In particular, observations from the current guest cannot update the expected PCR composite. An unexpected measurement ends enrollment.

The candidate persistent owner handle is 0x81015701. The provision operation checks that this slot is free. It never evicts an existing persistent key. The only possible source of persistence is a newly created transient P-256 object with the existing RuntimeGuard TPM template. A fresh verifier nonce binds certification and the quote. The external verify step checks the signatures, key name, object attributes, challenge, quote selection and digest, AK and TPM boot continuity. This is a key enrollment statement. A new complete session and independent evidence are still required for a real Pod and signed report T. The quote operation can refresh an existing enrollment without replacing the object.

## Model entry

The guest generates its own transport key. The control host signs its CSR, pins the server certificate and retains its separate server key. No private TLS key crosses the SSH channel. The ephemeral issuing key is not retained. Transport credentials expire after seven days. The loopback endpoint requires an authenticated channel to the controller at runtime.

The staged dispatch.py client requires an isolated Python interpreter, a read-only verified model and code, a protected independent receipt and two additional signed liveness replies. Both the external single-use ledger and Pod-local consumption are mandatory. The pending templates remain on disk. A live external admission authority, the guest control socket, the policy and assignment context, a hardware-bound T and a gated K3s transition are still needed before admission. No pending file is a permission. No native NVIDIA fallback is authorized.

## Follow-up transport work on the control machine

After the VM was deallocated, controller_transport.py was placed on the independent control machine. live_bridge.py was staged for a future transfer. Neither participated in A2. The server binds to loopback only. A future session must set up an authenticated, loopback-only reverse tunnel, the root-protected application socket and a separately authenticated decision service. The server requires exactly two OCI and three live requests. It checks the peer certificate fingerprint, the challenge and stage sequence, process continuity and independent response signatures. A controller that merely repeats requests cannot supply authority. No signing service, trust material, authenticated session, permission to act or E10 grant is implicit in these files. The two transport extensions have not been executed.
