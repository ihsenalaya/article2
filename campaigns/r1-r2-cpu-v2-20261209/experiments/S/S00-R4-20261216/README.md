# S R4 · Interrupted qualification

SC02, SC03 and SC04 completed. SC03 recorded 1,000 independent receipts. SC08 stopped at the local archive boundary because the new private encryption key was missing. The mismatched decision was never submitted. A 20 s Pod deletion wait also expired. The Pod was absent before the empty trial namespace was retired. SC08 is incomplete. No SC09 challenge, pilot, formal reservation or formal trial followed. No formal outcome is inferred. The three roles were restored and deallocated. Instance views cover all four CPU VMs. The conservative compute estimate is 546 s × 1.059 USD/h, or 0.161 USD. The separate [new qualification](../S00-R4-20261216-B/README.md) adds an offline issuer and archive test.

## Original design


See the [prospective protocol](../../../protocol/S00-R4-20261216/README.md) and [full roster](../../../protocol/S00-R4-20261216/slots.csv). This archive starts at zero. No previous trial, control, pilot, synthetic call or historical replay contributes to the denominator.

The controller schedules the four arms in a balanced block on one worker boot. At a clean boundary a new segment requires separate enrollment, qualification and a link to the previous verified ledger. A reserved slot cannot be issued again. A partial block cannot be silently discarded or restarted.

The qualification-only metadata client uses the already archived 582 ms scheduling hint before creating a disposable Pod. The control-plane audit is restricted to this qualification and restored before pilots. No such intervention occurs during measurement. For SC09, distinguish removal of all rules and absence of permissive stale configurations from retention of deny-only map entries. Record the latter explicitly. Agent continuity is evaluated within each trial or dedicated cleanup trajectory.

The Linux guard uses Windows UTC and inclusive ticks for the reservation only. Worker CLOCK_MONOTONIC, the activation interval of the specific leaf, the independent marker and TQ1 uncertainties determine scientific observations. A backup process is release-only. A second host-side release guard has a separate time bound. No claim is made about protection against complete loss of the physical host. Enrollment and instance identifiers are compared locally and exported as hashes. Only the filtered evidence and public keys are intended for public replay.
