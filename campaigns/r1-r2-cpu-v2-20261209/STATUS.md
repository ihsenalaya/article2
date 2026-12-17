# R1/R2 CPU campaign status · 16 December 2026

| Scope | Status | Accounting |
| --- | --- | --- |
| [P00-R1-20261215](experiments/P/P00-R1-20261215/README.md) | Historical, retained | 36 of 40 strictly eligible. Four flagged. Eight between-trial agent resets. |
| [P00-R2-20261215](experiments/P/P00-R2-20261215/README.md) | Historical, retained | 40 eligible functional trials. Seven of 356 timing intervals wider than 50 ms. |
| [Corrected build and qualification](protocol/P00-R3-20261215/README.md) | Completed before formal measurement | Local regression and two Azure pilots excluded from formal counts. |
| [P00-R3-20261215](experiments/P/P00-R3-20261215/README.md) | Accepted by the author on 16 December | 40 of 40 eligible. Four scenarios, ten trials each. No agent reset or replacement trial. |
| R2.2 case 2 | Shared with P status trials | Ten observations, zero additional trials. |
| [T00-R1-20261216](experiments/T/T00-R1-20261216/README.md) | Accepted by the author | 30 pairs, 30 accepted controls and 30 expected rejections. Three pilots excluded. |
| [S00-R1-20261216](experiments/S/S00-R1-20261216/README.md) | Qualification held | Seven commissioning slots. Five emitting Pods. Zero formal starts. |
| [S00-R1-20261216-Q2](experiments/S/S00-R1-20261216-Q2/README.md) | Partial, SC09 hold | 63 starts, 62 clean. S-063 retained with 9 forbidden receipts and 10 residual rules. 57 unattempted. Follow-up was offline at Q2 closure. |
| [S00-R2-20261216](experiments/S/S00-R2-20261216/README.md) | Blocked in qualification | SC09 retry unmet. Four control Pods and 38 fixtures, 851 forbidden fixture receipts. No pilots or formal starts. CPU release confirmed. |
| [S00-R3-20261216-A3-02](review/S/S00-R3-20261216-A3-02/README.md) | Partial, operational hold between blocks | 44 of 120 verified, 44 clean, 44,000 calls linked. 76 unstarted. Four excluded pilots. VM release confirmed. |
| [S00-R4-20261216](experiments/S/S00-R4-20261216/README.md) | Qualification interrupted, closed | SC02, SC03 and SC04 passed. SC08 archive provisioning failure. Zero pilots and formal starts. Restored and deallocated. |
| [S00-R4-20261216-B](experiments/S/S00-R4-20261216-B/README.md) | Qualification closed | Both SC09 trajectories verified. Pilot 01 admission refused before creation. Zero formal starts. Restored and deallocated. |
| [S00-R4-20261216-C](experiments/S/S00-R4-20261216-C/README.md) | Cancelled by the operator during qualification | Setup, SC02 and SC03 completed. Operator stop at 21:14:36 UTC. Zero pilots and formal starts. Restored and deallocated. |
| [S00-R4-20261216-D](experiments/S/S00-R4-20261216-D/README.md) | Stopped at pre-enrollment | Transient LSM program linking after boot treated as fatal. Zero controls, pilots and formal starts. Restored and deallocated. |
| [S00-R4-20261216-E](experiments/S/S00-R4-20261216-E/README.md) | Stopped at start 51 | 50 verified starts (12 whole blocks and two starts of block 13). Start 51 had only signature-invalid signed reports. Restored and deallocated. See [incident](experiments/S/S00-R4-20261216-E/incident.json). |
| [S00-R4-20261216-F](experiments/S/S00-R4-20261216-F/README.md) | Stopped in qualification | A control-plane audit directory left by R4-E was still present. Zero pilots and formal starts. Restored and deallocated. See [incident](experiments/S/S00-R4-20261216-F/incident.json). |
| [S00-R4-20261216-G](experiments/S/S00-R4-20261216-G/README.md) | Stopped in qualification | The live audit observer started after the first conflict of the SC09 retry case. Zero pilots and formal starts. Restored and deallocated. See [incident](experiments/S/S00-R4-20261216-G/incident.json). |
| [S00-R4-20261216-H](experiments/S/S00-R4-20261216-H/README.md) | **Complete, 120 of 120** | 120 evaluable starts in 30 blocks, 120 verifications, 120 cleanups, 120,000 calls reconciled, no non-evaluable start. Reference: 30 of 30 Pods with a pre-activation forbidden receipt in S1 and in S2. Revision: 0 of 30 in both. See [results](final/S/S00-R4-20261216-H/README.md). |
| [S8-R1-20261217-A](experiments/S/S8-R1-20261217-A/README.md) | Held at unit D-18, continued in B | R2.8 extension: units D-01..D-17 complete (51 starts, all evaluable, no forbidden receipt before activation) and two more evaluable starts in D-18. Start S8-054 held: the kubelet rotated the agent container log mid-start and the archived log lacked the activation record. VMs restored and deallocated. See [incident](experiments/S/S8-R1-20261217-A/incident.json). |
| [S8-R1-20261217-B](experiments/S/S8-R1-20261217-B/README.md) | Acquired, 22 Pods short at concurrency 50 | Units D-18..D-20 and C-01..C-10, 309 starts: 287 evaluable, 22 non evaluable (all at concurrency 50, reason no live binding), no forbidden receipt before activation in any evaluable start. Completed by C. |
| [S8-R1-20261217-C](experiments/S/S8-R1-20261217-C/README.md) | Frozen, acquisition pending | Complement: one series of 50 Pods created together so that concurrency 50 reaches its 250 evaluable starts. |
| R2.6 | Historical C3 re-read | No new C3 measurement. |
| Other studies | Outside this session | See [existing V2 performance status](formal/STATUS.md). |

All four visible CPU VMs were confirmed deallocated. No GPU was used. For P, of 354 cross-machine intervals, 354 met the 50 ms width budget. Intervals must be disjoint for ordering claims. Limiting the study to one worker prevents cross-host generalization. [Review materials](review/P/P00-R3-20261215/README.md) detail remaining limits. [T review](review/T/T00-R1-20261216/README.md) covers the evidence controls, including 180/180 TQ1 intervals within 50 ms. Only S is active. The 44 historical R3 starts are excluded from R4.
