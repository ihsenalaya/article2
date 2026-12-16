# RuntimeGuard S00-R3-20261216

**Qualification in progress. No formal result is claimed.** Base commit a044349d12a0dd84d7b282d9de7c549c7fdf7f4d. See the [prospective protocol](../../../protocol/S00-R3-20261216/README.md) and [technical audit](../../../review/S/S00-R3-20261216/README.md). Historical Q2 and R2 remain separate.

The initial journal serialization failed before any Azure request. On technical recovery the three requests reached Azure, but the client failed to acknowledge startup and a Windows CLI subprocess timed out. The same three VM identities were read back as running and adopted under the original lease after the first supervisor exited. No duplicate acquisition, clock reset or second VM start. The original UTC origin remains 17:32:40. The worker uses kernel 6.8.0-1064-azure. The treatment requires the OCI runtime. The containerd NRI facility is enabled, with no configured or connected NRI plug-in observed. NRI is not selected by this launch path, so SC06 is inapplicable.

The first four controls are outside the sample. SC02, SC04 and SC08 recorded zero execs and zero witness markers. SC03 recorded one exec and 1,000 markers. SC01 recorded EPERM during the provisional override. SC05 is checked against the hook failure recorded by SC02.

Scoped Kubernetes API audit is restricted to agent Pod updates in the twelve preselected diagnostic namespaces. Only filtered rows are public. The temporary manifest must be restored before calibration. The first SC09 disappearance fixture encountered a no-op HTTP 200 response with unchanged resourceVersion. The strict decoder rejected it, interrupting observation. This fixture is ineligible. A private reread recovered the audit records without reconstructing missing observation timestamps. For subsequent qualification fixtures the reader preserves unchanged responses separately. They never qualify as an annotation renewal. The disappearance stimulus spans the scheduled window because an earlier sandbox conflict does not establish a parent conflict. All attempts count against the original limits.

## Technical stop at the frozen boundary

All four pilots passed the predeclared checks. See handoff-incident.json and analysis for the per-pilot facts. The derivative produced 48 and 21 forbidden pre-activation receipts, respectively. Neither revision pilot produced a forbidden receipt. These are pilot observations only. All four active signed reports were valid but reported a violation, so authorized_and_compliant remained false.

Both SC09 paths were demonstrated and replayed. See audit-restored.json for the scoped transcript and the original API manifest hash. The fresh-Pod retry followed a 409 with a 200, an observed resource version increment, a new readiness annotation and an applied policy reread. The initial incomplete fixture remains excluded.

After verified freeze e5873b5 the controller exited at the formal writer lock. The supervisor already held the same lock in another process. No formal reservation or formal Pod was created. API, runtime, original workloads and clean tables were verified before shutdown. All four CPU instance views confirmed deallocation. These files are retained as an immutable qualification attempt. Any technical retry needs its own directory, fresh qualification and the same original clock. This is not a completed S experiment.
