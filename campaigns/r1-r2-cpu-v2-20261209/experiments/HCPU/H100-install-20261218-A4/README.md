# A4 · Offline results for H100 commissioning

The directory name follows the installation series. This entry is software preparation only. There was no A4 VM session. The hardware count remains zero for A4.

| Question | Observation | Boundary |
|---|---|---|
| Can an inactive GPU denial be retired without treating a live owner as stale? | Agent and loader regression tests passed, including map readback and failed cleanup retry | Test maps and temporary directories. The kernel and host mount are untested in A4. |
| Does status sampling hide a predecessor? | The previous grant samples contain 1 and 3. The withholding samples contain 1 and 2. Four individual P-256 reports passed verification at issuance. | No attempt was made to reconstruct report 2 of the grant. These are historical signatures. |
| Can a skipped API update be collected? | The agent fixture wrote 100 prepared and 100 published files. The collector fixture read 1 and 3 from the API and recovered the archived 2. It rejected a missing predecessor, a rollback, substitution, unknown losses and an incomplete tail. | Synthetic publications. Host durability, pressure and timing need real verification. |
| Can both engine requests pass a protected handoff? | Five exchanges completed for each engine profile. Drift or replay blocked the simulated handoff. | The final engine was intercepted. No CUDA, tokens, weights or model results were produced. |
| Is the build reproducible? | The independent build matched the recorded OCI and executable digests. | Private BPF object or matching source toolchain required. No image was pushed. |

The initial sequential transport test exposed a loopback port reuse error. The new listener enables address reuse and retains single ownership. Test instances request ephemeral ports. An early collector fixture also used the wrong local archive root. The test now exercises the same directory layout as the controller.

See [the protocol and commands](../../../protocol/H100-activation-20261218-A4/README.md), [Python checks](python.log), [focused Go checks](focused.log), [package results](native.log), [new build](build.json) and [A3 historical verification](a3-signatures.json). Six focused Go tests include 17 nested cases. The package run also includes these tests. The tpmtrust package has no standalone tests in this checkout.

## Decision

Keep model admission closed until fresh controls on the dedicated H100 establish successful startup, trustworthy capture and clean retirement with this new binary. The earlier device pair cannot validate the new agent. Before H0, verify the live operator and agent digests, mount coverage, trigger and authorizer, actual Pod control peer, GPU assignment, loss and complete signed sequences, and absence of rules and configurations after each control. Preserve the existing confidential boot chain. No inference or E10 approval is implied.
