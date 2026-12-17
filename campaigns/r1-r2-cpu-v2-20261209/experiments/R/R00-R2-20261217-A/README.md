# RuntimeGuard R · R00-R2-20261217-A

[Protocol](../../../protocol/R00-R2-20261217-A/README.md) · [Roster](../../../protocol/R00-R2-20261217-A/slots.csv) · [Calibration slots](../../../protocol/R00-R2-20261217-A/pilot.csv) · [Conditions](../../../protocol/R00-R2-20261217-A/conditions.json)

Acquisition of the revocation-latency series (R2.2 case 1, R2.11, R1.3 R1-R4): 240 formal slots in 20 blocks of 12 (2 agent versions x 6
conditions: polling at 500, 1000, 2000, 5000 and 10000 ms, and watch with a 10 s fallback poll, 20 slots each), after 12 calibration slots
that are never counted. One slot is one fresh Pod authorised by a signed decision, probed every 500 ms for 120 s, whose decision is
deleted at the 60th second. The protocol fixes the question, the measurement chain, the classification of every slot and the tolerances
before any formal slot.

No development run or diagnostic contributes to the counts. Development runs are made on a separate tree and are not published.

Results are added to this file by the analysis after the acquisition is closed.
