# D1 functional acquisition notes

## Worker admission on 19 December 2026

The first preflight (f5d32700c1aa) stopped at the baseline check before any study namespace or application Pod existed. The Kubernetes node boot IDs were current. Agent status had not converged after the VM start. The earlier baseline is retained in setup.json. Both agent Pods kept the same UID and image, with one additional container start each. The new running container IDs and attempts were checked directly against the two local CRI inventories, then checked against the Kubernetes baseline again. The corrected baseline is recorded separately in admitted.json before any workload. Clocks are sampled again at readmission. Subsequent comparisons, including restoration, require that exact baseline. No object, identity or authorized operation from the stopped preflight counts toward the study.

## Supplementary exporter observations

A read-only check recorded the identity, image, readiness and restart count of both export containers before the first state, between states and after the second state of each Tetragon batch. The Tetragon pilot yielded many output lines for each single process. From the first study batch onwards we also retained a separate 65 s follow stream for each read phase, restricted to the same study policy and Pods. Each stream has its own output. The client timeout code 124 records the planned stop of the follow command. This observation adds no workload commands.

The primary endpoint still uses the original post-read query and counts each pair once. A supplementary comparison uses the full JSON record as a multiset key, including multiplicity. An overlap is the smaller occurrence count for a given key in the two sources. Identical event rows, distinct event rows and read commands are different units. Export density and completeness of the underlying event stream cannot be inferred from these captures. Neither a favorable nor an unfavorable tool status selected a retry.
