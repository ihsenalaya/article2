# E10 network · N8 controller incident

**No pilot or formal trial started. All ten formal trials remain outstanding.** Activation completed on 18 December 2026. Two excluded device controls recorded matched outcomes, with errno 0 for the grant and errno 1 for the withheld permission. Both completed cleanup. The same-node receiver and worker reported readiness.

During series setup, an integrity check detected a mismatch between the expected controller SHA-256 and the generated program on disk. The launcher stopped before it reserved any network slot. The build diagnosis identifies a `network_permit.app` transformation after the guard digest was set. The two hashes independently establish the mismatch. Reconstructing the edit sequence requires the private build inputs.

There was no model launch, network observation or key decision for this series. The device controls provide no application-level evidence of fresh attestation or physical GPU assignment. Null trial fields indicate unavailable observations.

## Closure and public replay

The manager, agent and supervisor records confirm restoration. Deallocation was recorded at 23:26:09 UTC and confirmed by instance view at 23:26:17 UTC. The reservation lasted 690.38 seconds. Estimated compute cost was USD 1.3386 at USD 6.98 per hour.

Run `python3 -IB verify.py` with Python 3.10 or later. This checks file digests, the recorded controller mismatch, counts, chronology and compute arithmetic. Recomputing the source hashes or verifying the private records requires the restricted originals.
