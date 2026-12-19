# P1 — Owner constraints before first application execution

This is a targeted functional demonstration for R2.14. The unit is a single
authenticated request and, if admitted by OPA, one fresh held container.
The identifiers and expected effects are fixed by cases.json. All attempts,
including technical failures, are retained. The controls have no statistical
power to estimate population rates. The closed N10 network series contributes
no P1 observations.

|Case|Environment|Request and material submitted|Expected deciding component and effect|
|---|---|---|---|
|1|CPU|Authenticated reader requests the real pinned workload|OPA refuses. No authorizing D, activation, start or key.|
|2|H100 CC|Authorized owner, control, both valid|Existing platform checks and authenticated observations allow launch.|
|3|H100 CC|Authorized owner, enriched, both valid and approved|Agent approves both owner references.|
|4|H100 CC|As 3, different approved VM reference only|Two valid components. Agent denies on VM reference.|
|5|H100 CC|As 3, different approved GPU reference only|Two valid components. Agent denies on GPU reference.|
|6|H100 CC|As 3, withhold GPU family after collection|VM alone verified. Agent reports GPUProofMissing.|
|7|H100 CC|As 3, withhold VM family after collection|GPU alone verified. Agent reports VMProofMissing. No joint assignment claim from this subset.|

## Frozen inputs and observations

The owner approves the pilot reference from the independently archived N10
enrollment. The model identifier, model manifest hash, exact container image,
execution, file, network and NVIDIA rights are in workload.json. A short-lived
Ed25519 request signed by a pre-enrolled lab principal binds the trial, unique
request ID, workload and time. The key-to-role mapping and all profiles are
frozen outside the Pod before acquisition. The controller selects the
preregistered owner dataset for each case. OPA evaluates launch.rego anew,
records an explicit decision ID equal to the unique authenticated request ID,
and supplies the requirements. There is no default grant. Revision is SHA-256
of canonical JSON containing the Rego SHA-256 and owner data before adding
the revision field. Input and response hashes use sorted compact JSON with
ASCII escapes. The decision, profile, identity and model hashes are checked
again at issuance. Only the authenticated allow path reaches Transit.

OpenBao Transit signs D using a non-exportable Ed25519 key. The operator
derives immutable P.spec and the agent verifies D and independently recomputes
the policy. Owner requirements in D and P distinguish the control and enriched
profiles. Control still requires both fresh valid platform components.
Enriched adds exact equality with the approved 32-byte SHA-256 quote composite
over PCRs 0, 2, 4 and 7 (lowercase hex without rehashing) and SHA-256 of UTF-8
ueid from the verified NRAS device JWT. Alternative references are SHA-256 of
the ASCII string R2.14/alternative/v1/ followed by the field name, slash and
original lowercase hex. They are fixed counterfactual requirements on the
same machine. They do not model physical migration. The challenge commits
to session ID, nonce, D and P hashes, node, Pod UID, cgroup, generation,
certified T key name, recipient, GPU, assignment, image and model, in the
legacy session wire order. P.status and evidence produced after the challenge
stay outside the P hash. Both historical assignment fields keep the same
mapping digest. T.trustBinding commits separately to enrollment.

The verifier signs a session- and container-bound statement with component
observations. The agent checks these observations, the permit signature,
current leaf, policy and generation. Age must be strictly below 50 seconds
and the permit is at most 15 seconds. The owner attestation status is
diagnostic. It carries the SHA-256 of the signed body and carries no
independent authority. The full acquired dossier is kept apart from the
exact submitted subset. Acquisition failure, invalidity, expiry, explicit
absence and reference mismatch remain distinct. A verifier failure cannot
be scored as an agent refusal.

For each positive require observable first program execution, an independently
verified signed T bound to hardware, a real KBS guard grant for encrypted
lot 1, decryption, synchronized GPU evidence and ten attributable vLLM outputs.
For each negative require a held launch request, a verified signed rejection
by the deciding component, the enforcement boundary, independent loss-free
runtime coverage through withdrawal, zero first starts, zero inference and
zero grants. The positive paths calibrate detection. A timeout, process
failure, absent logs or missing grant alone is inconclusive. An unexpected
start halts dependent acquisitions. Only a documented technical failure may
receive a new linked attempt ID. Never replace an adverse interpretable
outcome. Check identity, tables, clock boundaries and cleanup between units.
GPU-to-process attribution depends on authenticated host observations in
addition to hardware evidence. No claim concerns revoking ongoing CUDA work.
