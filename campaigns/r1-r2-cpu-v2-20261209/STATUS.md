# R1/R2 CPU campaign status · 15 December 2026

| Scope | Status | Accounting |
| --- | --- | --- |
| [P00-R1-20261215](experiments/P/P00-R1-20261215/README.md) | Historical, retained | 36 of 40 strictly eligible. Four flagged. Eight between-trial agent resets. |
| [Corrected build and qualification](protocol/P00-R2-20261215/README.md) | Completed before formal measurement | Local regression and two Azure pilots excluded from formal counts. |
| [P00-R2-20261215](experiments/P/P00-R2-20261215/README.md) | Measurements complete, independent review pending | 40 of 40 eligible. Four scenarios, ten trials each. No agent reset or replacement trial. |
| R2.2 case 2 | Shared with P status trials | Ten observations, zero additional trials. |
| Other studies | Outside this session | See [existing V2 performance status](formal/STATUS.md). |

All four visible CPU VMs were confirmed deallocated. No GPU was used. Of 356 cross-machine intervals, 349 met the 50 ms width budget. The remaining intervals cannot support coarse cross-host ordering at that resolution. Limiting the study to one worker prevents cross-host generalization. [Review materials](review/P/P00-R2-20261215/README.md) detail remaining limits.
