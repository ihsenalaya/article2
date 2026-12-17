# V22-R2-20261217-B — aborted before the first formal slot

Second attempt of the series, launched on 2026-12-17 (lease 20:27–20:36 UTC). It was **stopped by a second defect of the same line of the controller before any formal
slot ran**. It produced no result and none is claimed. It is kept, with its calibration record, and superseded by `V22-R2-20261217-C`.

* Qualification passed and the calibration slot `EP-01` was run and classified `evaluable` (never counted). The freeze was published.
* Attempt A had failed on the constant 3 compared with the number of calibration slots. The fix of series B read that number through a name that, inside
  `controller.preflight`, referred to another object (`AttributeError: 'function' object has no attribute 'pilots'`). Again a defect of the check, not of the experiment.
* The tooling was released in the normal way and verified deallocated (cumulative 44 930 s and 13.22 USD of the campaign cap of 60 h and 70 USD).
* Series C is the same experiment (variants, policies, criteria, sample size unchanged). The line is corrected and is now covered by an offline test
  (`test_controller.py`) that calls `preflight` with the calibration of this series and with a stale one.

The formal positions `V22-001..002` of this series were never started: there is no formal data here.
