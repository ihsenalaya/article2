# Amendment 1 — reservation of REXT-R2-20261217-A (17 December 2026, before any formal slot)

**Change.** The reservation is reduced from 9 000 s (series 7 200 s plus 1 200 s exit margin) to 6 000 s (series 4 800 s plus 1 200 s exit margin). The cost cap (3.00 USD), the sample (30 Pods,
ten per case, ten blocks of three), the calibration slots, the design, the criteria and the analysis are unchanged.

**Why.** The first launch attempt (15:16 UTC) stopped at admission with `host service horizon too short`: the host clock service that the lease depends on was started at 05:31 UTC for 12 hours
and had 8 057 s left, and a lease needs its duration plus 30 s inside that horizon. No lease was opened, no allocation was recorded, no machine was started (the four machines were
`PowerState/deallocated` before and after), and the Windows guard and the sentinel that had been started for the attempt were stopped by their owner. The attempt left no measurement.

**Effect.** The estimated duration of the series (about 60 minutes) is unchanged and the ceiling is still 1.35 times larger than the estimate; a series that needs retries beyond 4 800 s stops at the end of the
last block that fits, and the positions that do not run are declared. Nothing was measured before this amendment; the sizes were not chosen after seeing any result of REXT.
