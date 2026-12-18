# D1 negative continuation

## Scope

This prospective overlay requires a new measured stack pin, one new Pod and recipient per session, a signed four-lot plan and separate controls. It does not change the D1 positive stack. It has only been exercised locally with simulated CUDA, TPM, API, network and native verifier. The tests use real RSA-PSS, RSA-OAEP, Ed25519, AES-GCM and, in the integrated broker test, ECDSA. Outputs from these tests do not count as H100 observations.

Run the following from the D1 protocol directory, in separate interpreter processes.

~~~sh
python3 -B app/test_app.py
python3 -B app/variants/test_negative.py
python3 -B app/variants/test_broker_negative.py
~~~

The historical control replay separately requires the private A11 ledger and pinned native verifier. It never uses an old grant or private application key.

~~~sh
python3 -B app/replay_private.py "$STATE/h0-act-11"
~~~

The historical replay reconstructs the D1 envelope using a temporary local signer. Its measured inputs are the A11 device controls, the first observed running vLLM sample and the signed reports at their original timestamps. The original controller stored the outer transaction digest. The recreated envelope is a test fixture. It cannot establish current authorization or new hardware evidence.

## Frozen inputs and controller integration

1. Build a fresh A11 output tree. Call `app.variants.negative_overlay.apply(out)` in place of `app.overlay.apply(out)`. Bind the resulting stack pin, manifest and script hashes into the separately reviewed controller. The base D1 bridge, E10-only dispatch, same-boot controls, A11 identity checks, independent admission and external evidence verifier still apply. Import the generated preflight before loading C2 or its model adapter. Reject a module path mismatch.
2. Keep the current H0 permit deadline separate from the hard session stop. Sign the E10 subplan with recipient SPKI, deadline, arm guard, first 1 and count 4. For the network branch add variant violation and a witness object with a fixed RFC1918 IPv4 string, port between 1024 and 65535 and fresh 64-character lowercase hexadecimal marker. Configure a dedicated private laboratory listener, establish a positive witness and record the collection window independently. For revocation add variant revoke and the exact UID of the AIPlacementDecision that owns the policy. Do not mix the two variants.
3. Instantiate `app.variants.negative_channel.NegativeChannel` with the same signed context, Ed25519 verifier key, atomic writer and authenticated CRI log reader as the ordinary channel. Process ready and the first three guarded requests normally. Persist the original report, proof, broker transaction, encrypted batch digest, signed application receipt and ten classification rows per lot before moving on.
4. Call `channel.seal()` after the third receipt. Do not start a fourth request. The guest removes the classification callback and returns to A11 registration under the still-active policy. Process the normal CUDA identity check, live device sampling, staged acknowledgement, ordered Python model finalization and result fence. Together these establish a positive result boundary. The guest's continuation starts in the same process after model teardown. No additional inference, device open or CUDA kernel request is made by the continuation.
5. Call `channel.after_fence(json.loads(result_bytes))` after the independent positive checkpoint and before Pod termination. Check the controller deadline, current assignment lease and remaining shutdown margin. The normal A11 finalization timer is unchanged at 30 seconds from the retirement marker. A timeout is a technical incident and preserves the incomplete record.
6. For violation call `channel.witness()` once. The sole payload is the marker and a newline if the TCP connection succeeds. A negative network claim requires independent attribution to the same worker PID, host TID, application leaf, generation, port and syscall interval, a deny verdict, EPERM and no receiver marker during a complete positive-controlled window. The signed guest errno alone is insufficient. Preserve successful connections and timeouts. Keep D and the platform evidence valid and collect a new signed T containing the violation after the trigger.
7. For revocation capture a fresh pre-withdrawal observation, submit a conditional deletion of the approved D UID, journal the API request and authoritative absence readback, then call `gate.confirm_withdrawal()`. Call `channel.withdrawal(uid, readback)` with UID, absent flag, authoritative resourceVersion and request_ns and confirmed_ns from the same clock. Retain the exact readback externally. Verification of the targeted delete remains the responsibility of the external controller. Never treat a lost API response as deletion.
8. Call `service.release('guard',4,channel)` exactly once. Save the original reply privately before interpreting it, then use `channel.deliver(q,reply,box)`. The fourth command transmits the verdict and a commitment to the original broker response. The protocol does not accept a ciphertext or wrapped key in this state. A broker grant is recorded as an unexpected grant, even though no payload is forwarded. The application cannot be credited with enforcing a decision the broker got wrong. A valid network result requires T.violation, valid signed T, negative authorization and a positive counterfactual on the same request without T. Revocation requires D.revoked. Complete `channel.close()` and `channel.confirm_result(...)`, preserve all evidence and perform normal retirement and post-removal checks.
9. Keep the positive and negative boundaries separate in analysis. Receipt classification is insufficient for kernel, GPU, attestation, cleanup or network claims.

## Remaining hardware and controller requirements

The gate currently permits at most six seconds between the trusted observation and use of its snapshot, further limited by the actual permit and signer expiry. The pre-withdrawal snapshot can support a confirmed denial only while those constraints hold. Once P has disappeared, an ordinary Gate.observe cannot certify it as still active. If the broker transaction misses this window or the session cannot read the next signed frame, stop the branch and record missing evidence. Do not extend freshness or revive the previous snapshot.

The supplied guest and channel do not implement a real external witness collector, conditional Kubernetes deletion, a new policy for a post-withdrawal observation, or revocation-latency measurement across repeated independent requests. Those are controller and bench requirements. A single fourth denial cannot establish the last grant or the first durable rejection. No hardware run is authorized by this file.
