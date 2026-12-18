# Series E78-R2-20261218-A: interrupted

The series was stopped after 25 of 190 planned slots (the three probe units P-C2, P-C3, P-C4 and the units B01-C0, B01-C1; B01-C2 was executed, its publication was refused). Cause: the publication of a unit was refused because another actor had pushed to the same branch; the controller did not retry and closed the lease cleanly. The virtual machines were deallocated and the bench restored (restored.json). The final restoration proof (restoration.json) was not written because the check read a tool-agnostic inventory that has no RuntimeGuard maps; this was fixed in the successor series.

The slots of this series are kept and sealed as they are. They are not pooled with the successor series `E78-R2-20261218-B`, which runs the same design from the start.
