# D1 functional acquisition notes

## Worker admission on 19 December 2026

The first preflight (f5d32700c1aa) stopped at the baseline check before any study namespace or application Pod existed. The Kubernetes node boot IDs were current. Agent status had not converged after the VM start. The earlier baseline is retained in setup.json. Both agent Pods kept the same UID and image, with one additional container start each. The new running container IDs and attempts were checked directly against the two local CRI inventories, then checked against the Kubernetes baseline again. The corrected baseline is recorded separately in admitted.json before any workload. Clocks are sampled again at readmission. Subsequent comparisons, including restoration, require that exact baseline. No object, identity or authorized operation from the stopped preflight counts toward the study.
