# V22-R2-20261217-A — aborted before the first formal slot

This series was frozen and launched on 2026-12-17 (lease 20:16–20:25 UTC) and **stopped by a defect of the experiment tooling before any formal slot ran**. It
produced no result and none is claimed. It is kept, with its calibration record, and superseded by `V22-R2-20261217-B` (same protocol, defect fixed).

What happened:

* Qualification passed; the calibration slot `EP-01` (Pod 11, six generations, 88 decisions, 22 native controls) was run and classified `evaluable`
  (`calibration/`, `analysis` is not produced for calibration slots). The calibration is never counted.
* The freeze was published, then the controller refused to start the formal slots with `stale qualification`: `controller.preflight` compared the number of
  calibration slots recorded in `qualified.json` (1) with a constant 3 left over from the earlier E2 series, although this series has a single calibration slot
  (`pilot.csv`). It is a defect of the check, not of the experiment.
* The tooling was released in the normal way: machines restored and verified deallocated (cumulative 44 435 s and 13.07 USD of the campaign cap of 60 h and 70 USD).
* The criteria, the variants, the policies and the sample size are unchanged in series B. Only the constant of `controller.py` changed (compared with the number
  of calibration slots of the roster).

The formal positions `V22-001..002` of this series were never started: there is no formal data here.
