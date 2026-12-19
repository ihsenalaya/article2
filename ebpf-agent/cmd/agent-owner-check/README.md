# Owner gate replay

From ebpf-agent with its sibling operator checkout, run

    go test -count=1 ./cmd/agent-owner-check ./internal/gpugate ./internal/trustverify ./cmd/agent ./internal/policy ./internal/loader
    go build -trimpath -buildvcs=false -o /tmp/agent-owner-check ./cmd/agent-owner-check
    /tmp/agent-owner-check -input <private-snapshot.json>

Supply Policy, Decision and Pod as complete Kubernetes objects, including
the allow decision status and original signed token annotation. DecisionKey
and VerifierKey are independently pinned Ed25519 public keys in lowercase
hex. ExpectedAgent is the immutable agent image. Local is the independent
snapshot of Session, Boot, Container (bare ID), Name, Binding, Decision,
Policy, Node, UID, Cgroup (decimal string), KeyName, Challenge and Recipient
as strings plus PID, Generation and LeafID as integers. Permit is the original
compact JSON envelope with Body and Signature. Keep its exact signed bytes.
The CLI checks real time. For reproducible CPU fixtures the test signs fresh
synthetic inputs with ephemeral keys. Never update historical timestamps.

The CLI invokes the same D verification and GPU gate as the live agent.
The Kubernetes read, live leaf and map backend are simulated. The replay
ledger applies only to the current process. The CLI cannot release a process.
Exit 0 means the policy passed, 2 means admission failed and 1 means invalid
input. In the output, trusted is D/P verification, allowed is the gate
outcome and attestation is the status projection. Consult reason on failure.
A missing or invalid signed envelope cannot establish a component omission.

## Live profile

The signed assignment Body additionally carries OwnerVerdict with Recipient
(SHA-256 of the session recipient encoding), VM and GPU. Each valid family
has State, EvidenceSHA256, ReferenceSHA256 and Issued (Unix seconds), with
an actual challenge-bound proof and the observed measurement. Absent,
invalid, expired and acquisition_error carry State alone. The assignment
signature covers the existing identity fields and the entire verdict.
The protected TPM pin additionally supplies Challenge and Recipient, matching
Body.Challenge and Body.OwnerVerdict.Recipient. The initial challenge and
trust binding stay fixed when the verifier reattests. Each renewal requires
fresh evidence with its own nonce bound to the same context. The external
verifier archives and checks these transcripts. The agent checks signed
measurements, ages and their binding to the initial enrollment. It cannot
independently retrieve or verify a vendor quote.

Only D-derived references enter the immutable policy hash. The existing
assignment digests retain their original meaning. The verdict reference
is SHA-256 of the signed Body. A valid but unapproved measurement yields
valid=true and allowed=false. If authenticity, freshness or presence fails,
valid=false. An unassociated leaf or unverified signature cannot substantiate
a measurement mismatch. No old status grants access. The status ValidUntil
is capped by the permit, D and attestation lifetimes. OCI admission and
the map watchdog must retain their independent fresh-grant checks.

After a confirmed denial and successful map invalidation, the TPM signs a
dedicated receipt logged as RG_OWNER_DENIAL_V1, containing Body with
Attestation, Issued, Node, KeyName and a hex Signature. Verify the raw
P-256 r||s signature using the enrolled key against SHA-256 of
RuntimeGuard/owner-denial/v1, one NUL byte, then the exact compact Body.
This receipt neither asserts a joint attestation nor establishes absence of
a process. Require the independent execution observation and key ledger.
A missing receipt is an acquisition incident.

The H100 build retains the N10 grant retirement and signed report spool.
For equivalence, supply the original N10 BPF object (SHA-256
92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f)
as the Go build overlay for internal/bpfobjs/agent_x86_bpfel.o. The
tracked historical object has a different hash, so an ordinary build
cannot demonstrate byte identity with that bank.
