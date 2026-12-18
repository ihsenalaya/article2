# D1 same-guest network witness

## Scope and trust boundary

This is a prospective receiver for the violation variant. It runs on a dedicated unprivileged CPU process in the H100 guest, outside the protected Pod, with a separate ephemeral Ed25519 key. The controller, guest application, kernel collector and receiver have separate signing roles. No key is written by the receiver. Its only outbound data path is private standard output. The TCP listener never sends application data and cannot accept a command. An isolated control Pod in the same private subnet must provide the two positive markers. The server makes no Internet or external service requests.

The listener and the task share one kernel, VM administrator and clock. This design provides a distinct receiving process and independent observations within that trust boundary. It cannot establish physical CPU independence, independence from a compromised guest kernel or root, hostile-host resistance, remote attestation of the receiver process or the behavior of an external listener. Count and label it separately if the scientific protocol requires a physically separate machine. No hardware evidence is provided by this folder.

## Local checks

From the D1 protocol directory run

~~~sh
python -B app/variants/witness/test_witness.py
~~~

The twelve tests use generated in-memory keys and synthetic records. Socket creation, address discovery and interface lookup are blocked. The Linux receive loop test supplies fake descriptors instead. The tests cover the existing Ports and corroborate contracts, an attributed denial, actual marker reception despite a logged denial, a network error, malformed input, source and ordering failures, replay, signer and binding substitution, clock expiry and suspension, loss and counter drift, missing or ambiguous kernel events, and signed output ordering. The tests do not validate Linux device binding, real delivery, K3s routing or real kernel attribution.

## Deployment prerequisites for a separately approved run

* Use the measured listener.py and collector.py under a root-owned, non-writable directory, with a distinct non-root service account, no capabilities, no new privileges and only the authenticated private control channel on standard input and output. The listener disables core dumps and process dumpability. The interpreter requires isolation and disabled bytecode writes. Its only argument is the controller's public Ed25519 key as lowercase hexadecimal. Never supply a credential or signing key on a command line.
* The process requires permission to bind a fresh socket to cni0 using SO_BINDTODEVICE as an unprivileged user. It also checks the actual private IPv4 interface address and subnet. If this fails, retain the failure. No capability addition, wildcard bind, service, public address or host-loopback exception is supported.
* Choose a high, unused gateway port outside the configured NodePort range. The default NodePort interval 30000 through 32767 is explicitly rejected. The synthetic fixture uses 21981. Verify independently that no existing Service, host port, forwarding rule or proxy publishes the listener and that the observed CNI source addresses are preserved. The listener accepts only the committed control and model Pod IP addresses in the private cni0 subnet. The control Pod must be separately authenticated and ready. Do not send control traffic from the protected application.
* The controller must pin the ephemeral receiver public key independently over the authenticated, isolated process channel before accepting observations. A self-signed greeting alone is insufficient. Verify the expected boot against the existing allocation observation. Pin the independent kernel producer's key separately. Only the public signing keys and the application recipient SPKI are transmitted.
* All event comparisons in this variant use CLOCK_MONOTONIC on the worker. The hard limit is a signed absolute CLOCK_BOOTTIME deadline, at most 60 seconds from the receiver greeting, with a separate process alarm. The receiver rejects a change over 2 ms between elapsed monotonic and boottime readings. The shorter authorization, decision, experiment and shutdown limits remain in force. There is no renewal or retry path.

## Wire contract

Use one compact, sorted, canonical JSON object per line on the private channel, capped at 32 KiB. No multiplexing, pipelining, private key material, ciphertext or documents are accepted. Signatures on control, status, kernel and witness packets are Ed25519 over the domain constant in collector.py followed by the canonical body bytes. The Ed25519 packet is an object containing body and signature in lowercase hex. All hashes are SHA-256. The application frame retains its original RSA-PSS signature and is never re-signed by the controller.

1. Start the isolated receiver near the three-lot boundary. It emits a signed greeting containing witness_public, nonce, boot, boottime_ns and monotonic_ns. Check the known pin and boot using controller.accept_hello. Construct the existing Ports object with that public key as 32 bytes. Ports.binding is the immutable workload binding.
2. Start independent loss-aware kernel recording before opening the listener. Call controller.setup with the external signing key, greeting, Ports binding, actual signed context, pinned external kernel public key, application and control source IPs, absolute deadline, and the before and after marker hashes. The setup contains only marker commitments, the binding digest, greeting digest, addresses, port, deadline, public recipient SPKI, host PID, container identity and boot. It contains no marker preimage. Use three independently generated lowercase 64-hex markers. Each commitment hashes the ASCII hexadecimal value without its terminator. All three commitments must differ.
3. On the signed listening status, verify nonce, plan hash, listener identity and opening time. The separate positive source sends exactly its before marker followed by LF and closes. One marker occupies one connection. No TCP response body exists. Frames longer than 65 bytes, missing LF, extra bytes, unknown sources, reordered markers or missing EOF within one second invalidate the observation. The receiver emits a signed before-received status. No arbitrary payload is retained.
4. Send controller.reveal with the precommitted binding over the private channel. The receiver checks the full binding and the target commitment before producing the signed before envelope. The reveal includes the existing target marker required by Ports. The binding is never transmitted on the TCP listener. Deliver the original envelope to Ports, or store its exact canonical JSON without a trailing LF under the expected context digest followed by .before.json in a separate private spool. Preserve the signed status messages as well.
5. The existing channel issues its one signed application witness request after the positive result fence. Preserve the original signed application reply. Each successful marker arrival produces a signed target-received status independently of later trace validation. Preserve that status even if no attribution can be established. The receiver accepts no more than one target marker from the precise model Pod IP.
6. After the application attempt, the control Pod sends the distinct after marker and closes. The receiver keeps a 200 ms drain interval, rejects further connections and changes in the listener identity, interface or kernel TcpExt loss counters, and closes the socket before emitting the signed drained status. Its window includes actual receive timestamps, source addresses, marker hashes, worker boot, clock domain and host-level loss counters. The absence claim is confined to this bounded, positively controlled window.
7. The external collector closes its matching coverage interval and supplies the signed kernel packet below. Call controller.finish with the original signed guest reply, signed kernel packet and audited window. The receiver rechecks both signatures and timing. It emits the original Ports-compatible after envelope and exits. Provide that envelope directly or as the canonical .after.json spool entry. Retain the complete kernel packet, underlying records, raw application reply and signed status log for independent replay.
8. The closed interval uses one host clock. The existing intersite_error_ns field is zero only to represent the absence of a cross-host subtraction. The explicit timing_scope identifies this convention. It does not estimate cross-machine accuracy. A separate observer must bound local_error_ns within the 2 ms budget.

## Kernel evidence supplied by an independent producer

The receiver has no kernel instrumentation or command to generate an event. The kernel packet must be signed with the independent precommitted key and the KERNEL domain. Its body contains the following fields.

| Field | Requirement |
|---|---|
| plan_sha256, binding_sha256, guest_sha256 | Canonical digests of the original setup body, full Ports binding and exact application result |
| boot, clock | Same assigned worker boot and CLOCK_MONOTONIC |
| open_ns, close_ns | Trace coverage includes the complete listener window and ends before verification |
| local_error_ns | Independently measured positive bound no greater than 2,000,000 ns |
| complete, lost | Explicit true and integer zero from the producer |
| sources | Separate hashes of raw syscalls, hook, mapping and loss artifacts |
| records | Exactly one matched event, with no imputed fields |

The event keys are uid, container, boot, generation, leaf, host_pid, host_tid, pid, tid, ip, port, entry_ns, verdict_ns, return_ns, decision, mode and retval. The worker must independently link the observed application thread to the host thread. The present guest is the main thread of the same single process. Refuse an unmatched child, missing host TID, missing port, unavailable hook mode or an inferred verdict. An older H0_DENY line without these fields is insufficient. A producer signature is a commitment to records, not a substitute for review of those records.

An attributed refusal requires the exact matching hook verdict in enforce mode, EPERM on the corresponding connect, the independent positive controls, a complete loss-free window and no matching receipt. A recorded target marker remains an observed effect even under a contradictory hook log. A connection failure or absent trace is insufficient to establish a refusal. A separate analysis must verify current D, the signed T transition, the actual fourth key request and broker decision, and the same-request counterfactual. This witness cannot confer authorization on those operations.
