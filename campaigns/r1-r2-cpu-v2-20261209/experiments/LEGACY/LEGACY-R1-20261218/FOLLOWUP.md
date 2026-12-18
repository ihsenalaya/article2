# E1 follow-up at 50 Pods

The primary [25 deployments](https://github.com/ihsenalaya/article2/tree/952ea3e88e7d4b9c028e413b5df1eeed7880dc42/campaigns/r1-r2-cpu-v2-20261209/experiments/LEGACY/LEGACY-R1-20261218) are frozen. The first 50-Pod deployment reached 49 active policies. The rejection for Pod 042 remains a censored failure. Once the namespace has been deleted there is no way to observe a later activation for that same UID.

## Plan fixed before a new allocation

At the author's request, perform one additional independent deployment of 50 Pods, `LEGACY-E1-N050-06`. Use a new namespace, UIDs and decisions. [The plan](plan.py) copies the first 50-Pod configuration and changes only the slot and repetition number. The same worker, images, CPU restriction, admission rules, calibration, clock sampling, 180 s timeout and strict activation endpoint apply. Use the existing pilot, control plane and worker A. Keep worker B deallocated. A separate public directory named `followup` isolates the acquisition, receipts and estimates. The original archive remains the source of closed, expired ledger records for admission.

Retain the complete outcome even if a policy does not activate. Only a documented acquisition failure justifies another attempt. The original five-deployment estimate stays primary. Report all six deployments separately at this population and give a pooled descriptive sensitivity analysis, with the selection of this extra deployment explicitly acknowledged. Do not select only the successful deployments. Include a separate row for the new Pod with ordinal 042 and distinguish its UID from the original one. This control cannot identify the cause of the earlier rejection.
